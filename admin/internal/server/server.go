// Package server implements the controller: admin API (bearer token) and worker API (mTLS).
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	cxadmin "github.com/clofix/filevps/admin/internal/connectx"
	databaseState "github.com/clofix/filevps/admin/internal/database"
	kubernetesState "github.com/clofix/filevps/admin/internal/kubernetes"
	"github.com/clofix/filevps/admin/internal/objectstore"
	"github.com/clofix/filevps/admin/internal/pki"
	"github.com/clofix/filevps/admin/internal/sshsecure"
	"github.com/clofix/filevps/admin/internal/stateguard"
	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/clofix/filevps/worker/pkg/scheduler"
)

type Server struct {
	migrations        sync.Map // VPS ID -> *vpsMigration
	networkChanges    sync.Map // VPS ID -> pendingNetworkChange
	clones            sync.Map // source VPS ID -> *cloneJob
	automationBusy    sync.Map // VPS ID -> scheduled backup or data clone running
	automation        *automationStore
	quotaMu           sync.Mutex
	license           *controllerLicense
	monitoring        *monitoringStore
	balancers         *loadBalancerStore
	applicationKeyMu  sync.Mutex
	applications      *serverlessStore
	Store             store.Store
	CA                *pki.CA
	AdminToken        string
	Sched             scheduler.Config
	UIDir             string
	LogDir            string
	S3                *objectstore.Store
	S3MasterAddress   string
	databases         *databaseState.State
	databaseError     error
	databaseDownloads map[string]databaseDownloadGrant
	databaseTransfers map[string]bool
	kubernetes        *kubernetesState.State
	kubernetesError   error
	billing           *billingStore
	dns               *dnsStore
	vpcs              *vpcStore
	sshKeys           *sshKeyStore
	logs              *logStore
	firewall          *firewallStore
	efs               *efsStore
	clusters          *clusterServiceStore
	securityCenter    *securityCenterStore
	docker            *dockerStore
	waf               *wafStore
	secrets           *secretsStore
	metricsHistory    *metricsHistoryStore

	placeMu         sync.Mutex
	failMu          sync.Mutex
	failures        map[string][]time.Time
	usageMu         sync.RWMutex
	usage           map[string]proto.InstanceMetrics
	services        map[string][]proto.ServiceStatus
	serviceInstalls map[string]map[string]string
	volumeFileMu    sync.Mutex
	volumeFileWait  map[string]volumeFileWaiter
	cxLoginFails    connectXLoginFails
	dnsRuntimeOnce  sync.Once
	dnsRuntime      *dnsRuntime
	zoneCAMu        sync.Mutex
	zoneCA          *zoneCA
	backups         map[string]proto.BackupInfo
	certificates    *certificateStore
	platform        *platformStore
	images          *imageCatalog
	s3Pool          *s3PoolSettings
	vre             *vreStore
	mfaMu           sync.Mutex
	mfaPending      map[string]mfaChallenge
	// lifecyclePending holds optimistic start/stop/restart until the worker
	// acknowledges the transition (avoids stale RUNNING heartbeats flickering UI).
	lifecycleMu      sync.Mutex
	lifecyclePending map[string]lifecycleWait
	SSHSecure        *sshsecure.Service
	ConnectX         *cxadmin.Service
	StateGuard       *stateguard.Service
	stateGuardSigner stateguard.Signer
}

type lifecycleWait struct {
	Want  string // RESTARTING | STOPPING | STARTING
	Acked bool
	At    time.Time
}

type volumeFileWaiter struct {
	workerID string
	result   chan proto.OpResult
}

func New(s store.Store, ca *pki.CA, adminToken, uiDir string) *Server {
	dataDir := os.Getenv("CLOFIX_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/clofix-controller"
	}
	server := &Server{license: loadControllerLicense(dataDir), monitoring: loadMonitoring(dataDir), balancers: loadBalancers(dataDir), applications: loadServerless(dataDir), billing: loadBilling(dataDir), dns: loadDNS(dataDir), vpcs: loadVPCs(dataDir), automation: loadAutomation(dataDir), sshKeys: loadSSHKeys(dataDir), logs: loadLogs(dataDir), firewall: loadFirewall(dataDir), efs: loadEFS(dataDir), clusters: loadClusterServices(dataDir), securityCenter: loadSecurityCenter(dataDir), waf: loadWAF(dataDir), secrets: loadSecrets(dataDir), metricsHistory: loadMetricsHistory(dataDir), Store: s, CA: ca, AdminToken: adminToken, Sched: scheduler.DefaultConfig(), UIDir: uiDir, S3: objectstore.New(dataDir), S3MasterAddress: os.Getenv("CLOFIX_S3_MASTER_ADDRESS"), failures: map[string][]time.Time{}, usage: map[string]proto.InstanceMetrics{}, services: map[string][]proto.ServiceStatus{}, serviceInstalls: map[string]map[string]string{}, volumeFileWait: map[string]volumeFileWaiter{}, backups: map[string]proto.BackupInfo{}, certificates: loadCertificates(dataDir), platform: loadPlatform(dataDir), images: loadImageCatalog(dataDir), s3Pool: loadS3PoolSettings(dataDir), vre: loadVRE(dataDir), lifecyclePending: map[string]lifecycleWait{}}
	server.initDatabases(dataDir)
	server.initKubernetes(dataDir)
	server.initDocker(dataDir)
	server.syncSchedFromVRE()
	return server
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// ---------------- admin API ----------------

func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	s.licenseRoutes(mux)
	s.certificateRoutes(mux)
	s.platformRoutes(mux)
	s.imageCatalogRoutes(mux)
	s.s3PoolRoutes(mux)
	s.monitoringRoutes(mux)
	s.metricsRoutes(mux)
	s.logRoutes(mux)
	s.firewallRoutes(mux)
	s.wafRoutes(mux)
	s.vreRoutes(mux)
	s.securityRoutes(mux)
	s.secretsRoutes(mux)
	s.efsRoutes(mux)
	s.clusterServiceRoutes(mux)
	s.loadBalancerRoutes(mux)
	s.applicationRoutes(mux)
	s.managedRoutes(mux)
	s.databaseRoutes(mux)
	s.dockerRoutes(mux)
	s.kubernetesRoutes(mux)
	s.billingRoutes(mux)
	s.dnsRoutes(mux)
	s.vpcRoutes(mux)
	s.automationRoutes(mux)
	s.sshKeyRoutes(mux)
	s.sshSecureRoutes(mux)
	s.connectXRoutes(mux)
	s.stateGuardRoutes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/ca.pem", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(s.CA.CertPEM)
	})
	// Public bootstrap for worker build/enroll (same trust model as ca.pem).
	// Includes worker license capacity so agents can check the limit before connecting.
	mux.HandleFunc("GET /api/installation-id", s.publicInstallationBootstrap)
	mux.HandleFunc("POST /api/auth/register", s.registerAuth)
	mux.HandleFunc("POST /api/auth/login", s.loginAuth)
	mux.HandleFunc("POST /api/auth/login/mfa", s.loginMFAAuth)
	mux.HandleFunc("POST /api/auth/logout", s.auth(s.logoutAuth))
	mux.HandleFunc("GET /api/auth/me", s.auth(s.meAuth))
	mux.HandleFunc("GET /api/profile", s.auth(s.getProfile))
	mux.HandleFunc("PUT /api/profile", s.auth(s.updateProfile))
	mux.HandleFunc("POST /api/profile/mfa/setup", s.auth(s.setupProfileMFA))
	mux.HandleFunc("POST /api/profile/mfa/enable", s.auth(s.enableProfileMFA))
	mux.HandleFunc("POST /api/profile/mfa/disable", s.auth(s.disableProfileMFA))
	mux.HandleFunc("GET /api/accounts", s.auth(s.listAccounts))
	mux.HandleFunc("POST /api/accounts", s.auth(s.createAccountUser))
	mux.HandleFunc("PUT /api/accounts/{id}", s.auth(s.updateAccountUser))
	mux.HandleFunc("POST /api/accounts/{id}/suspend", s.auth(s.suspendAccount))
	mux.HandleFunc("POST /api/accounts/{id}/resume", s.auth(s.resumeAccount))
	mux.HandleFunc("POST /api/accounts/{id}/stop-services", s.auth(s.stopAccountServices))
	mux.HandleFunc("DELETE /api/accounts/{id}", s.auth(s.deleteAccountUser))
	mux.HandleFunc("POST /api/enrollment-tokens", s.auth(s.createToken))
	mux.HandleFunc("GET /api/iam/me", s.auth(s.iamMe))
	mux.HandleFunc("GET /api/iam/users", s.auth(s.listIAMUsers))
	mux.HandleFunc("POST /api/iam/users", s.auth(s.saveIAMUser))
	mux.HandleFunc("PUT /api/iam/users/{id}", s.auth(s.saveIAMUser))
	mux.HandleFunc("POST /api/iam/users/{id}/suspend", s.auth(s.suspendIAMUser))
	mux.HandleFunc("POST /api/iam/users/{id}/resume", s.auth(s.resumeIAMUser))
	mux.HandleFunc("DELETE /api/iam/users/{id}", s.auth(s.deleteIAMUser))
	mux.HandleFunc("GET /api/iam/users/{id}/keys", s.auth(s.listIAMUserKeys))
	mux.HandleFunc("POST /api/iam/users/{id}/keys", s.auth(s.createIAMUserKey))
	mux.HandleFunc("POST /api/iam/users/{id}/keys/{key}/suspend", s.auth(s.suspendIAMUserKey))
	mux.HandleFunc("POST /api/iam/users/{id}/keys/{key}/resume", s.auth(s.resumeIAMUserKey))
	mux.HandleFunc("DELETE /api/iam/users/{id}/keys/{key}", s.auth(s.revokeIAMUserKey))
	mux.HandleFunc("GET /api/iam/groups", s.auth(s.listIAMGroups))
	mux.HandleFunc("POST /api/iam/groups", s.auth(s.saveIAMGroup))
	mux.HandleFunc("PUT /api/iam/groups/{id}", s.auth(s.saveIAMGroup))
	mux.HandleFunc("DELETE /api/iam/groups/{id}", s.auth(s.deleteIAMGroup))
	mux.HandleFunc("GET /api/iam/policies", s.auth(s.listIAMPolicies))
	mux.HandleFunc("POST /api/iam/policies", s.auth(s.saveIAMPolicy))
	mux.HandleFunc("PUT /api/iam/policies/{id}", s.auth(s.saveIAMPolicy))
	mux.HandleFunc("DELETE /api/iam/policies/{id}", s.auth(s.deleteIAMPolicy))
	mux.HandleFunc("GET /api/workers", s.auth(s.listWorkers))
	mux.HandleFunc("POST /api/workers/{id}/drain", s.auth(s.setStatus("draining")))
	mux.HandleFunc("POST /api/workers/{id}/activate", s.auth(s.setStatus("active")))
	mux.HandleFunc("POST /api/workers/{id}/revoke", s.auth(s.setStatus("revoked")))
	mux.HandleFunc("GET /api/instances", s.auth(s.listInstances))
	mux.HandleFunc("GET /api/backups", s.auth(s.listBackups))
	mux.HandleFunc("POST /api/instances/{id}/backups", s.auth(s.createBackup))
	mux.HandleFunc("POST /api/backups/{id}/migrate", s.auth(s.migrateBackup))
	mux.HandleFunc("POST /api/instances/{id}/migrate", s.auth(s.migrateInstance))
	mux.HandleFunc("GET /api/instances/{id}/network", s.auth(s.getInstanceNetwork))
	mux.HandleFunc("PUT /api/instances/{id}/tags", s.auth(s.setInstanceTags))
	mux.HandleFunc("GET /api/instance-tags", s.auth(s.listInstanceTagKeys))
	mux.HandleFunc("POST /api/instances/{id}/stop-protection", s.auth(s.setStopProtection))
	mux.HandleFunc("POST /api/instances/{id}/clone", s.auth(s.cloneInstance))
	mux.HandleFunc("POST /api/instances/{id}/network", s.auth(s.updateInstanceNetwork))
	mux.HandleFunc("GET /api/instances/{id}/migration", s.auth(s.getInstanceMigration))
	mux.HandleFunc("DELETE /api/backups/{id}", s.auth(s.deleteBackup))
	mux.HandleFunc("GET /api/volumes", s.auth(s.listVolumes))
	mux.HandleFunc("POST /api/volumes", s.auth(s.createVolume))
	mux.HandleFunc("PUT /api/volumes/{id}", s.auth(s.editVolume))
	mux.HandleFunc("DELETE /api/volumes/{id}", s.auth(s.deleteVolume))
	mux.HandleFunc("POST /api/volumes/{id}/attach", s.auth(s.attachVolume))
	mux.HandleFunc("POST /api/volumes/{id}/detach", s.auth(s.detachVolume))
	mux.HandleFunc("GET /api/volumes/{id}/files", s.auth(s.listVolumeFiles))
	mux.HandleFunc("GET /api/volumes/{id}/file", s.auth(s.readVolumeFile))
	mux.HandleFunc("PUT /api/volumes/{id}/file", s.auth(s.writeVolumeFile))
	mux.HandleFunc("DELETE /api/volumes/{id}/file", s.auth(s.deleteVolumeFile))
	mux.HandleFunc("POST /api/volumes/{id}/folder", s.auth(s.createVolumeFolder))
	mux.HandleFunc("GET /api/volumes/{id}/archive", s.auth(s.archiveVolumeFolder))
	mux.HandleFunc("POST /api/volumes/{id}/move", s.auth(s.moveVolumeObject))
	mux.HandleFunc("POST /api/instances/{id}/resources", s.auth(s.updateInstanceResources))
	mux.HandleFunc("GET /api/storage/s3", s.auth(s.getS3Config))
	mux.HandleFunc("PUT /api/storage/s3", s.auth(s.saveS3Config))
	mux.HandleFunc("GET /api/storage/connections", s.auth(s.listS3Connections))
	mux.HandleFunc("POST /api/storage/connections", s.auth(s.createS3Connection))
	mux.HandleFunc("PUT /api/storage/connections/{id}", s.auth(s.updateS3Connection))
	mux.HandleFunc("DELETE /api/storage/connections/{id}", s.auth(s.deleteS3Connection))
	mux.HandleFunc("GET /api/storage/connections/{id}/objects", s.auth(s.listS3Objects))
	mux.HandleFunc("GET /api/storage/connections/{id}/object", s.auth(s.getS3Object))
	mux.HandleFunc("PUT /api/storage/connections/{id}/object", s.auth(s.putS3Object))
	mux.HandleFunc("DELETE /api/storage/connections/{id}/object", s.auth(s.deleteS3Object))
	mux.HandleFunc("POST /api/storage/connections/{id}/folders", s.auth(s.createS3Folder))
	mux.HandleFunc("GET /api/storage/connections/{id}/archive", s.auth(s.archiveS3Folder))
	mux.HandleFunc("POST /api/storage/connections/{id}/move", s.auth(s.moveS3Object))
	mux.HandleFunc("POST /api/instances/{id}/s3-mount", s.auth(s.mountS3))
	mux.HandleFunc("DELETE /api/instances/{id}/s3-mount", s.auth(s.unmountS3))
	mux.HandleFunc("POST /api/instances/{id}/ports", s.auth(s.addPortMapping))
	mux.HandleFunc("PUT /api/instances/{id}/ports/{hostPort}", s.auth(s.updatePortMapping))
	mux.HandleFunc("PUT /api/instances/{id}/ports/managed/{guestPort}", s.auth(s.setManagedPortPublish))
	mux.HandleFunc("DELETE /api/instances/{id}/ports/managed/{guestPort}", s.auth(s.deleteManagedPortPublish))
	mux.HandleFunc("POST /api/instances/{id}/protection", s.auth(s.setProtectionMode))
	mux.HandleFunc("POST /api/instances/{id}/ssh-login", s.auth(s.setSSHLoginBlocked))
	mux.HandleFunc("POST /api/instances/{id}/password", s.auth(s.setInstancePassword))
	mux.HandleFunc("POST /api/instances/{id}/hostname", s.auth(s.setInstanceHostname))
	mux.HandleFunc("POST /api/instances/{id}/delete-protection", s.auth(s.setDeleteProtection))
	mux.HandleFunc("POST /api/instances/{id}/waf", s.auth(s.setWAFCategory))
	mux.HandleFunc("PUT /api/instances/{id}/waf/error-pages", s.auth(s.setWAFErrorPages))
	mux.HandleFunc("DELETE /api/instances/{id}/ports/{hostPort}", s.auth(s.deletePortMapping))
	mux.HandleFunc("GET /api/instances/{id}/logs", s.auth(s.instanceLogs))
	mux.HandleFunc("GET /api/instances/{id}/waf/logs", s.auth(s.wafErrorLogs))
	mux.HandleFunc("GET /api/instances/{id}/terminal", s.auth(s.instanceTerminal))
	mux.HandleFunc("GET /api/instances/{id}/files", s.auth(s.listInstanceFiles))
	mux.HandleFunc("GET /api/instances/{id}/file", s.auth(s.readInstanceFile))
	mux.HandleFunc("PUT /api/instances/{id}/file", s.auth(s.writeInstanceFile))
	mux.HandleFunc("DELETE /api/instances/{id}/file", s.auth(s.deleteInstanceFile))
	mux.HandleFunc("POST /api/instances/{id}/folder", s.auth(s.createInstanceFolder))
	mux.HandleFunc("GET /api/instances/{id}/archive", s.auth(s.archiveInstanceFolder))
	mux.HandleFunc("POST /api/instances/{id}/move", s.auth(s.moveInstanceObject))
	mux.HandleFunc("POST /api/instances", s.auth(s.createInstance))
	mux.HandleFunc("POST /api/instances/{id}/retry", s.auth(s.retryInstance))
	mux.HandleFunc("POST /api/instances/{id}/start", s.auth(s.instanceOp(proto.ActionStart)))
	mux.HandleFunc("POST /api/instances/{id}/stop", s.auth(s.instanceOp(proto.ActionStop)))
	mux.HandleFunc("POST /api/instances/{id}/restart", s.auth(s.instanceOp(proto.ActionRestart)))
	mux.HandleFunc("POST /api/instances/{id}/services/{name}", s.auth(s.serviceControl))
	mux.HandleFunc("GET /api/instances/{id}/services/{name}/error-log", s.auth(s.serviceErrorLog))
	mux.HandleFunc("POST /api/instances/{id}/install-service", s.auth(s.installService))
	mux.HandleFunc("POST /api/instances/{id}/uninstall-service", s.auth(s.uninstallService))
	mux.HandleFunc("DELETE /api/instances/{id}", s.auth(s.instanceOp(proto.ActionDelete)))
	if s.UIDir != "" {
		mux.Handle("/", s.uiHandler())
	}
	return s.routeALBDomain(mux)
}

var wafCategories = map[string]string{
	"protocol": "attack-protocol", "lfi": "attack-lfi", "rfi": "attack-rfi",
	"rce": "attack-rce", "php": "attack-php", "generic": "attack-generic",
	"xss": "attack-xss", "sqli": "attack-sqli", "fixation": "attack-fixation",
	"method": "id:911000-911999", "iprep": "id:910000-910999",
	"dos": "id:912000-912999", "scanner": "id:913000-913999",
	"protocol_enforcement": "id:920000-920999", "multipart": "id:922000-922999",
	"nodejs": "id:934000-934999", "java": "id:944000-944999",
	"shell": "language-shell", "powershell": "language-powershell",
	"javascript": "language-javascript", "aspnet": "language-aspnet",
	"disclosure": "attack-disclosure",
	"leakage_sql": "id:951000-951999", "leakage_java": "id:952000-952999",
	"leakage_php": "id:953000-953999", "leakage_iis": "id:954000-954999",
}

func (s *Server) setWAFCategory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Category string `json:"category"`
		Enabled  *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.Enabled == nil || wafCategories[in.Category] == "" {
		fail(w, http.StatusBadRequest, "category and enabled are required")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running to update WAF rules")
		return
	}
	if inst.Spec.ProtectionMode == nil || *inst.Spec.ProtectionMode {
		fail(w, http.StatusConflict, "disable Protection Mode before changing WAF rules; the rule file is on the guest filesystem")
		return
	}
	s.usageMu.RLock()
	wafInstalled := s.serviceInstalls[id]["owasp-waf"] == "INSTALLED"
	s.usageMu.RUnlock()
	if !wafInstalled {
		fail(w, http.StatusConflict, "install OWASP CRS WAF from CloFix Library before changing WAF rules")
		return
	}
	currentEnabled := true
	if current, exists := inst.Spec.OWASPProtection[in.Category]; exists {
		currentEnabled = current
	}
	if currentEnabled == *in.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "category": in.Category, "enabled": currentEnabled, "unchanged": true})
		return
	}
	previous := inst
	policy := make(map[string]bool, len(inst.Spec.OWASPProtection)+1)
	for key, enabled := range inst.Spec.OWASPProtection {
		policy[key] = enabled
	}
	policy[in.Category] = *in.Enabled
	inst.Spec.OWASPProtection = policy
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save WAF rule setting")
		return
	}
	actionID := proto.ActionUpdateWAF + "-" + in.Category + "-" + strconv.FormatBool(*in.Enabled)
	op := proto.Operation{ID: id + "/" + actionID + "/" + randHex(4), Action: proto.ActionUpdateWAF, InstanceID: id, Spec: &inst.Spec, WAFCategory: in.Category, WAFEnabled: *in.Enabled}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue WAF rule update")
		return
	}
	s.audit(r, "instance.waf."+in.Category, id, fmt.Sprintf("enabled=%t", *in.Enabled), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "category": in.Category, "enabled": *in.Enabled, "queued": true})
}

var wafErrorPageStatuses = map[string]bool{"403": true, "404": true, "406": true, "429": true, "500": true}

const maxWAFErrorPageBytes = 65536

func (s *Server) setWAFErrorPages(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Status string `json:"status"`
		HTML   string `json:"html"`
		Pages  map[string]string `json:"pages"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWAFErrorPageBytes+4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	pages := map[string]string{}
	if len(in.Pages) > 0 {
		pages = in.Pages
	} else if in.Status != "" {
		pages[in.Status] = in.HTML
	} else {
		fail(w, http.StatusBadRequest, "status+html or pages map is required")
		return
	}
	for status, html := range pages {
		if !wafErrorPageStatuses[status] {
			fail(w, http.StatusBadRequest, "supported statuses: 403, 404, 406, 429, 500")
			return
		}
		if strings.ContainsRune(html, 0) {
			fail(w, http.StatusBadRequest, "error page HTML cannot contain null bytes")
			return
		}
		if len(html) > maxWAFErrorPageBytes {
			fail(w, http.StatusBadRequest, "error page HTML must be 64 KB or smaller")
			return
		}
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running to update WAF error pages")
		return
	}
	if inst.Spec.ProtectionMode == nil || *inst.Spec.ProtectionMode {
		fail(w, http.StatusConflict, "disable Protection Mode before updating WAF error pages")
		return
	}
	s.usageMu.RLock()
	wafInstalled := s.serviceInstalls[id]["owasp-waf"] == "INSTALLED"
	s.usageMu.RUnlock()
	if !wafInstalled {
		fail(w, http.StatusConflict, "install OWASP CRS WAF before setting custom error pages")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	previous := inst
	merged := make(map[string]string, len(inst.Spec.WAFErrorPages)+len(pages))
	for key, value := range inst.Spec.WAFErrorPages {
		merged[key] = value
	}
	for status, html := range pages {
		html = strings.TrimSpace(html)
		if html == "" {
			delete(merged, status)
		} else {
			merged[status] = html
		}
	}
	inst.Spec.WAFErrorPages = merged
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save WAF error pages")
		return
	}
	op := proto.Operation{ID: id + "/" + proto.ActionUpdateWAFErrorPages + "/" + randHex(4), Action: proto.ActionUpdateWAFErrorPages, InstanceID: id, Spec: &inst.Spec}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue WAF error page update")
		return
	}
	s.audit(r, "instance.waf.error_pages", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "pages": merged, "queued": true})
}

// uiHandler renders each UI route as a separate HTML document while sharing the
// same navigation, stylesheet, and browser code.
func (s *Server) uiHandler() http.Handler {
	files := http.FileServer(http.Dir(s.UIDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanURL := pathpkg.Clean("/" + r.URL.Path)
		if cleanURL == "/create" {
			http.Redirect(w, r, "/instances?create=1", http.StatusSeeOther)
			return
		}
		if cleanURL == "/cluster-services" || cleanURL == "/clusters" {
			http.Redirect(w, r, "/redis-services", http.StatusSeeOther)
			return
		}
		if cleanURL == "/login" || cleanURL == "/register" {
			setAuthSecurityHeaders(w)
			if s.authPageRateLimited(r) {
				w.Header().Set("Retry-After", "60")
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			if _, ok := s.authenticate(r); ok {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			http.ServeFile(w, r, filepath.Join(s.UIDir, "pages", strings.TrimPrefix(cleanURL, "/")+".html"))
			return
		}
		page, title, instanceID, isPage := uiPage(cleanURL)
		if isPage {
			p, ok := s.authenticate(r)
			if !ok {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			// VRE is CloFix platform-admin only (not account root or IAM users).
			if page == "vre" && p.Kind != "admin" {
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			t, err := template.ParseFiles(filepath.Join(s.UIDir, "layout.html"), filepath.Join(s.UIDir, "pages", page+".html"))
			if err != nil {
				http.Error(w, "UI page could not be loaded", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if err := t.ExecuteTemplate(w, "layout", struct{ Page, Title, InstanceID string }{page, title, instanceID}); err != nil {
				return
			}
			return
		}
		name := strings.TrimPrefix(cleanURL, "/")
		candidate := filepath.Join(s.UIDir, filepath.FromSlash(name))
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			w.Header().Set("Cache-Control", "no-store")
			files.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

func uiPage(route string) (page, title, instanceID string, ok bool) {
	switch route {
	case "/":
		return "home", "Console Home", "", true
	case "/instances":
		return "instances", "FileVPS", "", true
	case "/health-checks":
		return "health-checks", "Health Checks", "", true
	case "/databases":
		return "databases", "Managed Databases", "", true
	case "/kubernetes", "/cks":
		return "kubernetes", "CKS", "", true
	case "/workers":
		return "workers", "Workers", "", true
	case "/load-balancers":
		return "load-balancers", "Load Balancers", "", true
	case "/applications":
		return "applications", "Applications", "", true
	case "/docker":
		return "docker", "Docker", "", true
	case "/services":
		return "services", "CloFix Library", "", true
	case "/security":
		return "security", "CloFix Security Center", "", true
	case "/storage/s3":
		return "storage", "Object Storage", "", true
	case "/volumes":
		return "volumes", "Persistent Volumes", "", true
	case "/backups":
		return "backups", "VPS Backups", "", true
	case "/settings":
		return "settings", "Settings", "", true
	case "/billing":
		return "billing", "Billing & Payments", "", true
	case "/dns":
		return "dns", "DNS Service", "", true
	case "/vpc":
		return "vpc", "VPC", "", true
	case "/iam":
		return "iam", "Identity and Access Management", "", true
	case "/audit":
		return "audit", "Audit Trail", "", true
	case "/secrets":
		return "secrets", "Secrets Manager", "", true
	case "/profile":
		return "profile", "My Profile", "", true
	case "/users":
		return "users", "Users", "", true
	case "/logs":
		return "logs", "Log Service", "", true
	case "/firewall":
		return "firewall", "Firewall", "", true
	case "/waf":
		return "waf", "WAF", "", true
	case "/vre":
		if !vreBuildEnabled() {
			return "", "", "", false
		}
		return "vre", "Virtual Resource Engine", "", true
	case "/efs":
		return "efs", "EFS", "", true
	case "/redis-services":
		return "redis-services", "Redis Cluster", "", true
	}
	parts := strings.Split(strings.TrimPrefix(route, "/"), "/")
	if len(parts) == 2 && parts[0] == "load-balancers" && regexp.MustCompile(`^lb-[0-9a-f]{32}$`).MatchString(parts[1]) {
		return "load-balancers", "Load Balancer Details", parts[1], true
	}
	if len(parts) == 2 && (parts[0] == "kubernetes" || parts[0] == "cks") && regexp.MustCompile(`^cks-[0-9a-f]{32}$`).MatchString(parts[1]) {
		return "kubernetes", "CKS Cluster", parts[1], true
	}
	if len(parts) == 2 && parts[0] == "instances" && apiInstanceID.MatchString(parts[1]) {
		return "details", "VPS Details", parts[1], true
	}
	if len(parts) == 3 && parts[0] == "waf" && parts[1] == "bindings" && regexp.MustCompile(`^waf-[0-9a-f]{32}$`).MatchString(parts[2]) {
		return "waf-binding", "WAF Binding", parts[2], true
	}
	return "", "", "", false
}

func (s *Server) requireLiveWorker(w http.ResponseWriter, workerID string) bool {
	wk, err := s.Store.GetWorker(workerID)
	if err != nil || wk.Status != "active" || time.Since(wk.LastHeartbeat) > time.Minute {
		fail(w, http.StatusServiceUnavailable, "worker is offline or not heartbeating; try again after the worker reconnects to the controller")
		return false
	}
	return true
}

func (s *Server) setProtectionMode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.Enabled == nil {
		fail(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot change protection while VPS is deleting")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	wasEnabled := inst.Spec.ProtectionMode == nil || *inst.Spec.ProtectionMode
	if wasEnabled == *in.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "protection_mode": wasEnabled, "unchanged": true})
		return
	}
	previous := inst
	inst.Spec.ProtectionMode = in.Enabled
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save protection setting")
		return
	}
	spec := inst.Spec
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + proto.ActionUpdateProtection + "/" + randHex(4), Action: proto.ActionUpdateProtection, InstanceID: id, Spec: &spec}); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue protection update")
		return
	}
	s.audit(r, "instance.protection", id, fmt.Sprintf("enabled=%t", *in.Enabled), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "protection_mode": *in.Enabled, "queued": true, "restart_required": inst.State == proto.StateRunning})
}

func (s *Server) setInstancePassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || !validRootPassword(in.Password) {
		fail(w, http.StatusBadRequest, "password must be 8–128 characters without line breaks or colons")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot change password while VPS is deleting")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	previous := inst
	inst.Spec.PasswordAuth = true
	// Mark pending so the UI can wait for worker success instead of treating
	// an already-enabled password_auth flag as "applied".
	inst.Error = "password update pending"
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save password setting")
		return
	}
	spec := inst.Spec
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + proto.ActionSetPassword + "/" + randHex(4), Action: proto.ActionSetPassword, InstanceID: id, Spec: &spec, RootPassword: in.Password}); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue password update")
		return
	}
	s.audit(r, "instance.password", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "queued": true, "password_auth": true})
}

func (s *Server) setInstanceHostname(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Hostname string `json:"hostname"`
		Name     string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	raw := strings.TrimSpace(in.Hostname)
	if raw == "" {
		raw = strings.TrimSpace(in.Name)
	}
	if raw == "" {
		fail(w, http.StatusBadRequest, "VPS name is required")
		return
	}
	label := dnsLabel(raw)
	if label == "" {
		fail(w, http.StatusBadRequest, "VPS name must be a hostname-safe label (letters, digits, hyphen)")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot rename while VPS is deleting")
		return
	}
	if strings.TrimSpace(inst.Spec.Hostname) == label {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "hostname": label, "unchanged": true})
		return
	}
	inst.Spec.Hostname = label
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save VPS name")
		return
	}
	s.audit(r, "instance.hostname", id, label, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "hostname": label, "instance": inst})
}

func (s *Server) setSSHLoginBlocked(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.Enabled == nil {
		fail(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot change SSH login policy while VPS is deleting")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	wasBlocked := inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked
	if wasBlocked == *in.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "ssh_login_blocked": wasBlocked, "unchanged": true})
		return
	}
	previous := inst
	inst.Spec.SSHLoginBlocked = in.Enabled
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save SSH login policy")
		return
	}
	spec := inst.Spec
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + proto.ActionUpdateSSHLogin + "/" + randHex(4), Action: proto.ActionUpdateSSHLogin, InstanceID: id, Spec: &spec}); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue SSH login policy update")
		return
	}
	s.audit(r, "instance.ssh_login", id, fmt.Sprintf("blocked=%t", *in.Enabled), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "ssh_login_blocked": *in.Enabled, "queued": true, "restart_required": inst.State == proto.StateRunning})
}

func (s *Server) setDeleteProtection(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.Enabled == nil {
		fail(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot change delete protection while VPS is deleting")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	if inst.Spec.DeleteProtection == *in.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "delete_protection": inst.Spec.DeleteProtection, "unchanged": true})
		return
	}
	previous := inst
	inst.Spec.DeleteProtection = *in.Enabled
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save delete protection")
		return
	}
	spec := inst.Spec
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + proto.ActionUpdateDeleteProtection + "/" + randHex(4), Action: proto.ActionUpdateDeleteProtection, InstanceID: id, Spec: &spec}); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue delete protection update")
		return
	}
	s.audit(r, "instance.delete_protection", id, fmt.Sprintf("enabled=%t", *in.Enabled), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "delete_protection": *in.Enabled, "queued": true})
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		path := r.URL.Path
		if path == "/api/auth/me" || path == "/api/iam/me" || path == "/api/auth/logout" || strings.HasPrefix(path, "/api/profile") {
			r = r.WithContext(context.WithValue(r.Context(), iamPrincipalContextKey{}, p))
			h(w, r)
			return
		}
		resource := permissionResource(path)
		action := "manage"
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			action = "read"
		}
		if platformAdminResource(resource) && p.Kind != "admin" {
			fail(w, http.StatusForbidden, "this area is limited to CloFix administrators")
			return
		}
		// Workers list is required for FileVPS/Docker/CKS placement. Enrollment and
		// drain/activate/revoke stay platform-admin only.
		if resource == "workers" && p.Kind != "admin" {
			if action == "manage" || strings.HasPrefix(path, "/api/enrollment-tokens") {
				fail(w, http.StatusForbidden, "worker enrollment and lifecycle are limited to CloFix administrators")
				return
			}
		}
		if strings.HasPrefix(path, "/api/load-balancers/settings") && p.Kind != "admin" {
			fail(w, http.StatusForbidden, "NLB pool settings are limited to CloFix administrators")
			return
		}
		required := resource + ":" + action
		if p.Role == "Read Only" && action == "manage" {
			fail(w, http.StatusForbidden, "Read Only role cannot change resources")
			return
		}
		if resource == "iam" && action == "manage" {
			if p.Kind == "partner" || (p.Kind != "admin" && p.Kind != "root" && p.Role != "Full Administrator" && !p.Root) {
				fail(w, http.StatusForbidden, "IAM administration requires the Full Administrator role")
				return
			}
		}
		if !hasIAMPermission(p, required) {
			fail(w, http.StatusForbidden, "permission denied: "+required)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), iamPrincipalContextKey{}, p))
		if !s.enforceTenant(w, r, p) {
			return
		}
		s.licenseMutation(w, r, h)
	}
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		TTLMinutes int `json:"ttl_minutes"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	if in.TTLMinutes <= 0 || in.TTLMinutes > 24*60 {
		in.TTLMinutes = 60
	}
	tok := "cfe_" + randHex(32)
	exp := time.Now().Add(time.Duration(in.TTLMinutes) * time.Minute)
	if err := s.Store.CreateToken(hashToken(tok), exp, "admin"); err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.audit(r, "enrollment-token.create", "", "ok", nil)
	// Shown once; only the hash is stored.
	writeJSON(w, 201, map[string]any{"token": tok, "expires": exp})
}

func (s *Server) listWorkers(w http.ResponseWriter, r *http.Request) {
	ws, _ := s.Store.ListWorkers()
	if ws == nil {
		ws = []store.Worker{}
	}
	writeJSON(w, 200, ws)
}

func (s *Server) setStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if status == "active" {
			wk, e := s.Store.GetWorker(id)
			if e == nil && wk.Status == "revoked" {
				if e = s.checkQuota("workers", 1); e != nil {
					fail(w, 403, e.Error())
					return
				}
			}
		}
		if err := s.Store.SetWorkerStatus(id, status); err != nil {
			fail(w, 404, "worker not found")
			return
		}
		s.audit(r, "worker."+status, id, "ok", nil)
		writeJSON(w, 200, map[string]string{"id": id, "status": status})
	}
}

func (s *Server) listInstances(w http.ResponseWriter, r *http.Request) {
	is, _ := s.Store.ListInstances()
	if is == nil {
		is = []store.Instance{}
	}
	p := principalFrom(r)
	is = filterInstances(is, s.visibleAccountIDSet(p), p.Kind == "admin")
	type instanceView struct {
		store.Instance
		Metrics         proto.InstanceMetrics `json:"metrics"`
		Services        []proto.ServiceStatus `json:"services,omitempty"`
		ServiceInstalls map[string]string     `json:"service_installs,omitempty"`
		Migration       *vpsMigrationView     `json:"migration,omitempty"`
		Clone           map[string]any        `json:"clone,omitempty"`
	}
	views := make([]instanceView, 0, len(is))
	match := tagFilter(r.URL.Query().Get("tag"))
	s.usageMu.RLock()
	defer s.usageMu.RUnlock()
	for _, i := range is {
		if match != nil && !match(i) {
			continue
		}
		views = append(views, instanceView{Instance: i, Metrics: s.usage[i.ID], Services: s.services[i.ID], ServiceInstalls: s.serviceInstalls[i.ID], Migration: s.migrationView(i.ID), Clone: s.cloneView(i.ID)})
	}
	writeJSON(w, 200, views)
}

func (s *Server) listVolumes(w http.ResponseWriter, r *http.Request) {
	volumes, err := s.Store.ListVolumes()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not list volumes")
		return
	}
	if volumes == nil {
		volumes = []store.Volume{}
	}
	p := principalFrom(r)
	volumes = filterVolumes(volumes, s.visibleAccountIDSet(p), p.Kind == "admin")
	writeJSON(w, http.StatusOK, volumes)
}

func (s *Server) createVolume(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		WorkerID string `json:"worker_id"`
		LimitMB  int64  `json:"limit_mb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid volume settings")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if len(in.Name) < 1 || len(in.Name) > 80 || !apiInstanceID.MatchString(in.WorkerID) || in.LimitMB < 0 || (in.LimitMB > 0 && in.LimitMB < 64) || in.LimitMB > 1_048_576 {
		fail(w, http.StatusBadRequest, "volume name and worker are required; a hard limit must be 0 (unlimited) or 64–1,048,576 MB")
		return
	}
	if e := s.checkStorage(in.LimitMB<<20, in.LimitMB == 0); e != nil {
		fail(w, 403, e.Error())
		return
	}
	wk, err := s.Store.GetWorker(in.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "select an active worker")
		return
	}
	v := store.Volume{ID: "vol-" + randHex(8), AccountID: s.stampAccount(principalFrom(r)), Name: in.Name, WorkerID: in.WorkerID, State: "CREATING", LimitMB: in.LimitMB, Created: time.Now()}
	if err := s.Store.SaveVolume(v); err != nil {
		fail(w, http.StatusInternalServerError, "could not save volume")
		return
	}
	op := proto.Operation{ID: "volume/" + v.ID + "/create/" + randHex(4), Action: proto.ActionCreateVolume, VolumeID: v.ID, VolumeName: v.Name, VolumeLimitMB: v.LimitMB}
	if err := s.Store.QueueOp(v.WorkerID, op); err != nil {
		_ = s.Store.DeleteVolume(v.ID)
		fail(w, http.StatusInternalServerError, "could not queue volume creation")
		return
	}
	s.audit(r, "volume.create", v.ID, v.WorkerID, nil)
	writeJSON(w, http.StatusAccepted, v)
}

func (s *Server) editVolume(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name string `json:"name"`
	}
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid volume id")
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid volume settings")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if len(in.Name) < 1 || len(in.Name) > 80 {
		fail(w, http.StatusBadRequest, "volume name must be 1–80 characters")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	v, err := s.Store.GetVolume(id)
	if err != nil {
		fail(w, http.StatusNotFound, "volume not found")
		return
	}
	if v.State == "CREATING" || v.State == "ATTACHING" || v.State == "DETACHING" || v.State == "DELETING" {
		fail(w, http.StatusConflict, "wait for the current volume action to finish")
		return
	}
	v.Name = in.Name
	if err := s.Store.SaveVolume(v); err != nil {
		fail(w, http.StatusInternalServerError, "could not update volume")
		return
	}
	s.audit(r, "volume.edit", id, in.Name, nil)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) deleteVolume(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid volume id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	v, err := s.Store.GetVolume(id)
	if err != nil {
		fail(w, http.StatusNotFound, "volume not found")
		return
	}
	if v.DeleteProtection {
		fail(w, http.StatusConflict, "volume delete protection is enabled; disable it before deleting")
		return
	}
	if v.InstanceID != "" || v.State == "ATTACHED" || v.State == "ATTACHING" || v.State == "DETACHING" {
		fail(w, http.StatusConflict, "detach the volume before deleting it")
		return
	}
	if v.State != "READY" && v.State != "FAILED" {
		fail(w, http.StatusConflict, "volume is not ready to delete")
		return
	}
	previous := v
	v.State = "DELETING"
	v.Error = ""
	if err := s.Store.SaveVolume(v); err != nil {
		fail(w, http.StatusInternalServerError, "could not update volume")
		return
	}
	op := proto.Operation{ID: "volume/" + id + "/delete/" + randHex(4), Action: proto.ActionDeleteVolume, VolumeID: id}
	if err := s.Store.QueueOp(v.WorkerID, op); err != nil {
		_ = s.Store.SaveVolume(previous)
		fail(w, http.StatusInternalServerError, "could not queue volume deletion")
		return
	}
	s.audit(r, "volume.delete", id, "queued; data removal requested", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "queued": true, "data_deleted": true})
}

func (s *Server) attachVolume(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		InstanceID string `json:"instance_id"`
		GuestPath  string `json:"guest_path"`
	}
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid volume id")
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil || !apiInstanceID.MatchString(in.InstanceID) || !validS3MountPath(in.GuestPath) {
		fail(w, http.StatusBadRequest, "existing VPS and a clean guest path outside protected system directories are required")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	v, err := s.Store.GetVolume(id)
	if err != nil {
		fail(w, http.StatusNotFound, "volume not found")
		return
	}
	if v.State != "READY" {
		fail(w, http.StatusConflict, "volume must be ready and detached before attaching")
		return
	}
	inst, err := s.Store.GetInstance(in.InstanceID)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.WorkerID != v.WorkerID {
		fail(w, http.StatusConflict, "volume and VPS must be on the same worker")
		return
	}
	if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
		fail(w, http.StatusConflict, "VPS must be running or stopped")
		return
	}
	if storagePathsConflict(in.GuestPath, inst.Spec.S3MountPath) {
		fail(w, http.StatusConflict, "storage mount paths cannot overlap")
		return
	}
	for _, m := range inst.Spec.StorageMounts {
		if m.GuestPath != "" && storagePathsConflict(m.GuestPath, in.GuestPath) {
			fail(w, http.StatusConflict, "storage mount paths cannot overlap")
			return
		}
	}
	for _, m := range inst.Spec.EFSMounts {
		if storagePathsConflict(m.GuestPath, in.GuestPath) {
			fail(w, http.StatusConflict, "storage mount paths cannot overlap EFS")
			return
		}
	}
	prevInst, prevVol := inst, v
	inst.Spec.StorageMounts = append(inst.Spec.StorageMounts, proto.StorageMount{ID: v.ID, GuestPath: in.GuestPath})
	v.State = "ATTACHING"
	v.InstanceID = inst.ID
	v.GuestPath = in.GuestPath
	v.Error = ""
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save VPS mount")
		return
	}
	if err := s.Store.SaveVolume(v); err != nil {
		_ = s.Store.SaveInstance(prevInst)
		fail(w, http.StatusInternalServerError, "could not save volume attachment")
		return
	}
	op := proto.Operation{ID: inst.ID + "/" + proto.ActionUpdateStorageMounts + "/" + v.ID + "/" + randHex(4), Action: proto.ActionUpdateStorageMounts, InstanceID: inst.ID, Spec: &inst.Spec, VolumeID: v.ID}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(prevInst)
		_ = s.Store.SaveVolume(prevVol)
		fail(w, http.StatusInternalServerError, "could not queue volume attachment")
		return
	}
	s.audit(r, "volume.attach", id, inst.ID+":"+in.GuestPath, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "state": "ATTACHING", "restart_required": inst.State == proto.StateRunning})
}

func (s *Server) detachVolume(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid volume id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	v, err := s.Store.GetVolume(id)
	if err != nil {
		fail(w, http.StatusNotFound, "volume not found")
		return
	}
	if v.State != "ATTACHED" || v.InstanceID == "" {
		fail(w, http.StatusConflict, "volume is not attached")
		return
	}
	inst, err := s.Store.GetInstance(v.InstanceID)
	if err != nil {
		fail(w, http.StatusConflict, "attached VPS is unavailable")
		return
	}
	if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
		fail(w, http.StatusConflict, "VPS must be running or stopped")
		return
	}
	prevInst, prevVol := inst, v
	mounts := make([]proto.StorageMount, 0, len(inst.Spec.StorageMounts))
	found := false
	for _, m := range inst.Spec.StorageMounts {
		if m.ID == id {
			found = true
			continue
		}
		mounts = append(mounts, m)
	}
	if !found {
		fail(w, http.StatusConflict, "VPS metadata does not contain this volume mount")
		return
	}
	inst.Spec.StorageMounts = mounts
	v.State = "DETACHING"
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save VPS mount change")
		return
	}
	if err := s.Store.SaveVolume(v); err != nil {
		_ = s.Store.SaveInstance(prevInst)
		fail(w, http.StatusInternalServerError, "could not save volume state")
		return
	}
	op := proto.Operation{ID: inst.ID + "/" + proto.ActionUpdateStorageMounts + "/" + id + "/" + randHex(4), Action: proto.ActionUpdateStorageMounts, InstanceID: inst.ID, Spec: &inst.Spec, VolumeID: id}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(prevInst)
		_ = s.Store.SaveVolume(prevVol)
		fail(w, http.StatusInternalServerError, "could not queue volume detach")
		return
	}
	s.audit(r, "volume.detach", id, inst.ID, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "state": "DETACHING", "restart_required": inst.State == proto.StateRunning, "data_retained": true})
}

func validVolumeRelativePath(name string, allowRoot bool) bool {
	if name == "" {
		return allowRoot
	}
	if pathpkg.IsAbs(name) || pathpkg.Clean(name) != name || strings.ContainsAny(name, "\\\x00\r\n") || len(name) > 1024 {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (s *Server) requestVolumeFile(r *http.Request, volumeID string, request proto.VolumeFileRequest) (proto.VolumeFileResult, int, string) {
	if !apiInstanceID.MatchString(volumeID) || !validVolumeRelativePath(request.Path, request.Action == "list" || request.Action == "archive") {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid volume path"
	}
	if request.Action == "move" && !validVolumeRelativePath(request.Dest, false) {
		return proto.VolumeFileResult{}, http.StatusBadRequest, "invalid volume destination path"
	}
	volume, err := s.Store.GetVolume(volumeID)
	if err != nil {
		return proto.VolumeFileResult{}, http.StatusNotFound, "volume not found"
	}
	if volume.State != "READY" && volume.State != "ATTACHED" {
		return proto.VolumeFileResult{}, http.StatusConflict, "volume must be ready or attached to browse files"
	}
	worker, err := s.Store.GetWorker(volume.WorkerID)
	if err != nil || worker.Status != "active" {
		return proto.VolumeFileResult{}, http.StatusConflict, "volume worker is not active"
	}
	opID := "fileop/" + randHex(12)
	resultCh := make(chan proto.OpResult, 1)
	s.volumeFileMu.Lock()
	s.volumeFileWait[opID] = volumeFileWaiter{workerID: volume.WorkerID, result: resultCh}
	s.volumeFileMu.Unlock()
	op := proto.Operation{ID: opID, Action: "volume-file", VolumeID: volumeID, VolumeFile: &request}
	if err := s.Store.QueueOp(volume.WorkerID, op); err != nil {
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusInternalServerError, "could not queue worker file operation"
	}
	select {
	case result := <-resultCh:
		if !result.OK {
			return proto.VolumeFileResult{}, http.StatusBadRequest, result.Error
		}
		if result.VolumeFile == nil {
			return proto.VolumeFileResult{}, http.StatusBadGateway, "worker returned no file result"
		}
		return *result.VolumeFile, http.StatusOK, ""
	case <-time.After(30 * time.Second):
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusGatewayTimeout, "worker file operation timed out; refresh and try again"
	case <-r.Context().Done():
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return proto.VolumeFileResult{}, http.StatusRequestTimeout, "request cancelled"
	}
}

func (s *Server) listVolumeFiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	result, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "list", Path: r.URL.Query().Get("path")})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if result.Entries == nil {
		result.Entries = []proto.VolumeFileEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": r.URL.Query().Get("path"), "entries": result.Entries})
}

func (s *Server) readVolumeFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("path")
	result, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "read", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	if r.URL.Query().Get("text") == "1" {
		if len(result.Content) > 2<<20 {
			fail(w, http.StatusRequestEntityTooLarge, "file is larger than the 2 MB edit limit; download it instead")
			return
		}
		if !utf8.Valid(result.Content) {
			fail(w, http.StatusUnsupportedMediaType, "binary files cannot be edited as text")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"content": string(result.Content)})
		return
	}
	contentType := mime.TypeByExtension(filepath.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(pathpkg.Base(name), `"`, "")+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(result.Content)
}

func (s *Server) writeVolumeFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("path")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid volume file path")
		return
	}
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "file upload limit is 4 MB")
		return
	}
	_, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "write", Path: name, Content: content})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "volume.file.write", r.PathValue("id"), name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "path": name, "size": len(content)})
}

func (s *Server) createVolumeFolder(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil || !validVolumeRelativePath(input.Path, false) {
		fail(w, http.StatusBadRequest, "invalid volume folder path")
		return
	}
	_, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "mkdir", Path: input.Path})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "volume.folder.create", r.PathValue("id"), input.Path, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"created": true, "path": input.Path})
}

func (s *Server) deleteVolumeFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("path")
	if !validVolumeRelativePath(name, false) {
		fail(w, http.StatusBadRequest, "invalid volume path")
		return
	}
	_, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "delete", Path: name, Recursive: r.URL.Query().Get("recursive") == "1"})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "volume.file.delete", r.PathValue("id"), name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "path": name})
}

func (s *Server) archiveVolumeFolder(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("path")
	result, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "archive", Path: name})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+efsArchiveName(name)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(result.Content)
}

func (s *Server) moveVolumeObject(w http.ResponseWriter, r *http.Request) {
	var in struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Folder bool   `json:"folder"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "from and to paths are required")
		return
	}
	dest, err := efsMoveDest(in.From, in.To, in.Folder)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	src := strings.Trim(in.From, "/")
	_, code, message := s.requestVolumeFile(r, r.PathValue("id"), proto.VolumeFileRequest{VolumeID: r.PathValue("id"), Action: "move", Path: src, Dest: dest})
	if code != http.StatusOK {
		fail(w, code, message)
		return
	}
	s.audit(r, "volume.file.move", r.PathValue("id"), src+" -> "+dest, nil)
	writeJSON(w, http.StatusOK, map[string]any{"moved": true, "from": src, "to": dest})
}

func (s *Server) completeVolumeFileResult(workerID string, result proto.OpResult) {
	s.volumeFileMu.Lock()
	waiter, ok := s.volumeFileWait[result.OpID]
	if ok && waiter.workerID == workerID {
		delete(s.volumeFileWait, result.OpID)
	}
	s.volumeFileMu.Unlock()
	if ok && waiter.workerID == workerID {
		select {
		case waiter.result <- result:
		default:
		}
	}
}

func (s *Server) updateInstanceResources(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		RAMMB  int64   `json:"ram_mb"`
		CPU    float64 `json:"cpu"`
		DiskMB int64   `json:"disk_mb"`
		SwapMB int64   `json:"swap_mb"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid resource settings")
		return
	}
	if in.RAMMB < 128 || in.RAMMB > 1<<20 || in.CPU < .1 || in.CPU > 1024 || in.DiskMB < 128 || in.DiskMB > 1<<30 || in.SwapMB < 0 || in.SwapMB > 1<<20 {
		fail(w, http.StatusBadRequest, "RAM, CPU, disk allocation, or swap is outside supported limits")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
		fail(w, http.StatusConflict, "VPS resources can only be edited while running or stopped")
		return
	}
	wk, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "assigned worker is unavailable")
		return
	}
	if e := s.checkStorage((in.DiskMB-inst.Spec.DiskMB)<<20, false); e != nil {
		fail(w, 403, e.Error())
		return
	}
	oldRAM, oldSwap, oldDisk, oldCPU := uint64(inst.Spec.RAMMB)<<20, uint64(proto.SwapLimitMB(inst.Spec))<<20, uint64(inst.Spec.DiskMB)<<20, inst.Spec.CPU
	if wk.Capacity.RAMCommitted >= oldRAM {
		wk.Capacity.RAMCommitted -= oldRAM
	}
	if wk.Capacity.SwapCommitted >= oldSwap {
		wk.Capacity.SwapCommitted -= oldSwap
	}
	if wk.Capacity.DiskCommitted >= oldDisk {
		wk.Capacity.DiskCommitted -= oldDisk
	}
	if wk.Capacity.CPUAllocated >= oldCPU {
		wk.Capacity.CPUAllocated -= oldCPU
	}
	_, placeErr := scheduler.Place([]scheduler.Candidate{{ID: wk.ID, Active: true, LastHeartbeat: wk.LastHeartbeat, Capacity: wk.Capacity}}, scheduler.Request{RAM: uint64(in.RAMMB) << 20, Swap: uint64(in.SwapMB) << 20, Disk: uint64(in.DiskMB) << 20, CPU: in.CPU}, s.Sched, time.Now())
	if placeErr != nil {
		fail(w, http.StatusConflict, "worker cannot fit the requested resource limits: "+placeErr.Error())
		return
	}
	previous := inst
	wasRunning := inst.State == proto.StateRunning
	inst.Spec.RAMMB, inst.Spec.CPU, inst.Spec.DiskMB = in.RAMMB, in.CPU, in.DiskMB
	inst.Spec.SwapMB = &in.SwapMB
	if wasRunning {
		inst.State = proto.StateRestarting
	}
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save VPS resources")
		return
	}
	spec := inst.Spec
	op := proto.Operation{ID: id + "/" + proto.ActionUpdateResources + "/" + randHex(4), Action: proto.ActionUpdateResources, InstanceID: id, Spec: &spec}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue VPS resource update")
		return
	}
	s.audit(r, "instance.resources.update", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "queued": true, "restart_required": wasRunning, "disk_quota_enforced": false})
}

func (s *Server) canAccessS3Connection(r *http.Request, accountID string) bool {
	p := principalFrom(r)
	if p.Kind == "admin" {
		return true
	}
	// Legacy connections without account_id are platform-only.
	if accountID == "" {
		return false
	}
	return s.canAccessAccount(p, accountID)
}

func (s *Server) listS3Connections(w http.ResponseWriter, r *http.Request) {
	if err := s.normalizeLocalS3PoolEndpoints(); err != nil {
		fail(w, http.StatusInternalServerError, "could not update local S3 pool endpoint")
		return
	}
	items, err := s.S3.PublicConnections()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not read S3 connections")
		return
	}
	if items == nil {
		items = []objectstore.PublicConfig{}
	}
	out := make([]objectstore.PublicConfig, 0, len(items))
	for _, item := range items {
		if !s.canAccessS3Connection(r, item.AccountID) {
			continue
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, out)
}

// Local UI connections run from the admin container, where localhost points
// back to the admin process. Migrate the documented local S3 endpoint to the
// Compose service DNS name, keeping bucket and prefix in their own fields.
// When S3_ACCESS_KEY/S3_SECRET_KEY are set (Compose / native s3pool), keep the
// saved CloFix pool credentials aligned so a recreated gateway cannot leave
// the UI on InvalidAccessKeyId.
func (s *Server) normalizeLocalS3PoolEndpoints() error {
	items, err := s.S3.ListConnections()
	if err != nil {
		return err
	}
	poolAccess, poolSecret := os.Getenv("S3_ACCESS_KEY"), os.Getenv("S3_SECRET_KEY")
	for _, c := range items {
		u, parseErr := url.Parse(c.Endpoint)
		if parseErr != nil || u.Port() != "8333" {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		localEndpoint := host == "s3pool" || host == "localhost" || host == "127.0.0.1" || host == "::1"
		if !localEndpoint {
			continue
		}
		changed := false
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			u.Scheme, u.Host, u.Path, u.RawPath = "http", "s3pool:8333", "", ""
			u.RawQuery, u.Fragment = "", ""
			c.Endpoint = u.String()
			changed = true
		}
		// The built-in SeaweedFS gateway applies S3 bucket naming rules. Older
		// CloFix setup instructions used "Master", which is rejected due to
		// uppercase letters. Migrate that local pool bucket to its valid
		// lowercase equivalent; this does not affect external S3 connections.
		if strings.EqualFold(c.Bucket, "Master") && c.Bucket != "master" {
			c.Bucket = "master"
			changed = true
		}
		if host == "s3pool" && c.Provider != "clofix" {
			c.Provider = "clofix"
			changed = true
		}
		if poolAccess != "" && poolSecret != "" && (c.AccessKey != poolAccess || c.SecretKey != poolSecret) {
			c.AccessKey, c.SecretKey = poolAccess, poolSecret
			changed = true
		}
		if !changed {
			continue
		}
		if err := s.S3.SaveConnection(c); err != nil {
			return err
		}
	}
	return nil
}

// clofixS3Defaults points a CloFix S3 connection at the built-in pool. The endpoint
// is always the pool, so pool credentials are never sent to a user-chosen host.
func (s *Server) clofixS3Defaults(r *http.Request, c *objectstore.Config) error {
	endpoint := strings.TrimRight(os.Getenv("CLOFIX_S3_ENDPOINT"), "/")
	if endpoint == "" {
		endpoint = "http://s3pool:8333"
	}
	c.Endpoint = endpoint
	if c.Name == "" {
		c.Name = "CloFix S3"
	}
	if strings.TrimSpace(c.Bucket) == "" {
		c.Bucket = "master"
	}
	if strings.TrimSpace(c.Region) == "" {
		c.Region = "us-east-1"
	}
	if c.AccessKey == "" && c.SecretKey == "" {
		if principalFrom(r).Kind != "admin" {
			return fmt.Errorf("CloFix S3 access keys are required; ask a platform admin to create the CloFix S3 connection")
		}
		c.AccessKey, c.SecretKey = os.Getenv("S3_ACCESS_KEY"), os.Getenv("S3_SECRET_KEY")
		if c.AccessKey == "" || c.SecretKey == "" {
			return fmt.Errorf("the CloFix S3 pool credentials are not configured on the controller (S3_ACCESS_KEY / S3_SECRET_KEY)")
		}
	}
	return nil
}

func (s *Server) createS3Connection(w http.ResponseWriter, r *http.Request) {
	var c objectstore.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&c); err != nil {
		fail(w, http.StatusBadRequest, "invalid S3 connection")
		return
	}
	c.ID = "s3-" + randHex(8)
	c.AccountID = s.stampAccount(principalFrom(r))
	c.Name = strings.TrimSpace(c.Name)
	if c.Provider == "clofix" {
		if err := s.clofixS3Defaults(r, &c); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.S3.SaveConnection(c); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "storage.s3.create", c.ID, c.Name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"connection": objectstore.PublicConfig{ID: c.ID, AccountID: c.AccountID, Name: c.Name, Provider: c.Provider, Endpoint: c.Endpoint, Bucket: c.Bucket, Region: c.Region, Prefix: c.Prefix, Configured: true}})
}

func (s *Server) updateS3Connection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid connection id")
		return
	}
	old, err := s.S3.GetConnection(id)
	if err != nil || !s.canAccessS3Connection(r, old.AccountID) {
		fail(w, http.StatusNotFound, "S3 connection not found")
		return
	}
	var c objectstore.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&c); err != nil {
		fail(w, http.StatusBadRequest, "invalid S3 connection")
		return
	}
	c.ID = id
	c.AccountID = old.AccountID
	if c.AccountID == "" {
		c.AccountID = s.stampAccount(principalFrom(r))
	}
	if c.AccessKey == "" {
		c.AccessKey = old.AccessKey
	}
	if c.SecretKey == "" {
		c.SecretKey = old.SecretKey
	}
	if strings.TrimSpace(c.Name) == "" {
		c.Name = old.Name
	}
	if c.Provider == "" {
		c.Provider = old.Provider
	}
	if err := s.S3.SaveConnection(c); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "storage.s3.edit", id, c.Name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"connection": objectstore.PublicConfig{ID: c.ID, AccountID: c.AccountID, Name: c.Name, Provider: c.Provider, Endpoint: c.Endpoint, Bucket: c.Bucket, Region: c.Region, Prefix: c.Prefix, Configured: true}})
}

func (s *Server) deleteS3Connection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid connection id")
		return
	}
	connection, err := s.S3.GetConnection(id)
	if err != nil || !s.canAccessS3Connection(r, connection.AccountID) {
		fail(w, http.StatusNotFound, "S3 connection not found")
		return
	}
	if u, parseErr := url.Parse(connection.Endpoint); parseErr == nil && strings.EqualFold(u.Hostname(), "s3pool") {
		fail(w, http.StatusConflict, "CloFix S3 is the default worker storage and cannot be deleted")
		return
	}
	instances, _ := s.Store.ListInstances()
	for _, i := range instances {
		if i.Spec.S3MountPath != "" && (i.Spec.S3ConnectionID == id || (i.Spec.S3ConnectionID == "" && id == "s3-default")) {
			fail(w, http.StatusConflict, "unmount this connection from all VPSs before deleting it")
			return
		}
	}
	if s.efsUsesConnection(id) {
		fail(w, http.StatusConflict, "detach or delete EFS shares using this connection first")
		return
	}
	if err := s.S3.DeleteConnection(id); err != nil {
		if os.IsNotExist(err) {
			fail(w, http.StatusNotFound, "S3 connection not found")
		} else {
			fail(w, http.StatusInternalServerError, "could not delete S3 connection")
		}
		return
	}
	s.audit(r, "storage.s3.delete", id, "ok", nil)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) s3Connection(w http.ResponseWriter, r *http.Request) objectstore.Config {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid connection id")
		return objectstore.Config{}
	}
	c, err := s.S3.GetConnection(id)
	if err != nil || !s.canAccessS3Connection(r, c.AccountID) {
		fail(w, http.StatusNotFound, "S3 connection not found")
		return objectstore.Config{}
	}
	return c
}

func validS3ObjectKey(key string, allowEmpty bool) bool {
	if key == "" {
		return allowEmpty
	}
	if strings.HasPrefix(key, "/") || strings.ContainsAny(key, "\\\x00\r\n") || len(key) > 1024 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(key, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (s *Server) listS3Objects(w http.ResponseWriter, r *http.Request) {
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	prefix, cursor := r.URL.Query().Get("prefix"), r.URL.Query().Get("cursor")
	if !validS3ObjectKey(prefix, true) {
		fail(w, http.StatusBadRequest, "invalid bucket prefix")
		return
	}
	listing, err := objectstore.List(c, prefix, cursor)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, listing)
}

func (s *Server) getS3Object(w http.ResponseWriter, r *http.Request) {
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	key := r.URL.Query().Get("key")
	if !validS3ObjectKey(key, false) {
		fail(w, http.StatusBadRequest, "invalid object key")
		return
	}
	if r.URL.Query().Get("text") == "1" {
		b, contentType, err := objectstore.Get(c, key)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		if !utf8.Valid(b) || !(strings.HasPrefix(contentType, "text/") || strings.Contains(contentType, "json") || strings.Contains(contentType, "javascript") || strings.Contains(contentType, "xml")) {
			fail(w, http.StatusUnsupportedMediaType, "object is not editable text")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"content": string(b), "content_type": contentType})
		return
	}
	resp, err := objectstore.Open(c, key)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	defer resp.Body.Close()
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(pathpkg.Base(key), `"`, "")+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) putS3Object(w http.ResponseWriter, r *http.Request) {
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	key := r.URL.Query().Get("key")
	if !validS3ObjectKey(key, false) {
		fail(w, http.StatusBadRequest, "invalid object key")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<20))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "file exceeds the 128 MB upload limit")
		return
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = mime.TypeByExtension(filepath.Ext(key))
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if err := objectstore.Put(c, key, contentType, body); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, "storage.s3.object.put", c.ID, key, nil)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "key": key, "size": len(body)})
}

func (s *Server) createS3Folder(w http.ResponseWriter, r *http.Request) {
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	var in struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || !validS3ObjectKey(in.Key, false) {
		fail(w, http.StatusBadRequest, "invalid folder name")
		return
	}
	if !strings.HasSuffix(in.Key, "/") {
		in.Key += "/"
	}
	if err := objectstore.Put(c, in.Key, "application/x-directory", nil); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, "storage.s3.folder.create", c.ID, in.Key, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"created": true, "key": in.Key})
}

func (s *Server) deleteS3Object(w http.ResponseWriter, r *http.Request) {
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	key := r.URL.Query().Get("key")
	if !validS3ObjectKey(key, false) {
		fail(w, http.StatusBadRequest, "invalid object key")
		return
	}
	folder := strings.HasSuffix(key, "/")
	if err := objectstore.Delete(c, key, folder); err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, "storage.s3.object.delete", c.ID, key, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "key": key})
}

func (s *Server) archiveS3Folder(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	if !validS3ObjectKey(prefix, true) {
		fail(w, http.StatusBadRequest, "invalid bucket prefix")
		return
	}
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	writeObjectArchive(w, c, prefix, "s3")
}

func (s *Server) moveS3Object(w http.ResponseWriter, r *http.Request) {
	var in struct {
		From   string `json:"from"`
		To     string `json:"to"`
		Folder bool   `json:"folder"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "from and to paths are required")
		return
	}
	if strings.HasSuffix(strings.TrimSpace(in.From), "/") {
		in.Folder = true
	}
	dest, err := efsMoveDest(in.From, in.To, in.Folder)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	src := strings.Trim(in.From, "/")
	if !validS3ObjectKey(src, false) {
		fail(w, http.StatusBadRequest, "invalid object key")
		return
	}
	c := s.s3Connection(w, r)
	if c.ID == "" {
		return
	}
	if code, moveErr := moveObjectPrefix(c, src, dest, in.Folder); moveErr != nil {
		fail(w, code, moveErr.Error())
		return
	}
	s.audit(r, "storage.s3.object.move", c.ID, src+" -> "+dest, nil)
	writeJSON(w, http.StatusOK, map[string]any{"moved": true, "from": src, "to": dest})
}

func (s *Server) getS3Config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.S3.Public())
}

func (s *Server) saveS3Config(w http.ResponseWriter, r *http.Request) {
	configs, e := s.S3.ListConnections()
	if e != nil {
		fail(w, 503, "could not read S3 usage")
		return
	}
	delta := int64(0)
	if len(configs) == 0 {
		delta = 1
	}
	if e = s.checkQuota("s3-connections", delta); e != nil {
		fail(w, 403, e.Error())
		return
	}
	var c objectstore.Config
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&c); err != nil {
		fail(w, http.StatusBadRequest, "invalid S3 configuration")
		return
	}
	if err := s.S3.Save(c); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "storage.s3.configure", c.Bucket, "ok", nil)
	writeJSON(w, http.StatusOK, s.S3.Public())
}

func validS3MountPath(p string) bool {
	if !strings.HasPrefix(p, "/") || p == "/" || pathpkg.Clean(p) != p || strings.ContainsAny(p, "\\\x00\r\n") || len(p) > 256 {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	for _, root := range []string{"/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/var/lib", "/var/log", "/var/cache", "/var/run"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return false
		}
	}
	return true
}

func storagePathsConflict(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func (s *Server) mountS3(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		GuestPath    string `json:"guest_path"`
		ConnectionID string `json:"connection_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&in); err != nil || !validS3MountPath(in.GuestPath) {
		fail(w, http.StatusBadRequest, "guest_path must be a clean absolute guest path outside protected system directories")
		return
	}
	c, err := s.S3.GetConnection(in.ConnectionID)
	if err != nil || !s.canAccessS3Connection(r, c.AccountID) {
		fail(w, http.StatusConflict, "configure S3 storage first")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.getVisibleInstance(r, id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State == proto.StateDeleting {
		fail(w, http.StatusConflict, "cannot mount S3 while VPS is deleting")
		return
	}
	if inst.Spec.S3MountPath != "" && inst.Spec.S3MountPath != in.GuestPath {
		fail(w, http.StatusConflict, "unmount the current S3 path before changing it")
		return
	}
	for _, mount := range inst.Spec.StorageMounts {
		if mount.GuestPath != "" && storagePathsConflict(mount.GuestPath, in.GuestPath) {
			fail(w, http.StatusConflict, "S3 and local storage mount paths cannot overlap")
			return
		}
	}
	for _, mount := range inst.Spec.EFSMounts {
		if storagePathsConflict(mount.GuestPath, in.GuestPath) {
			fail(w, http.StatusConflict, "S3 and EFS mount paths cannot overlap")
			return
		}
	}
	previous := inst
	inst.Spec.S3MountPath = in.GuestPath
	inst.Spec.S3ConnectionID = c.ID
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save S3 mount setting")
		return
	}
	spec := inst.Spec
	mount := &proto.S3Mount{ConnectionID: c.ID, Endpoint: c.Endpoint, Bucket: c.Bucket, Region: c.Region, Prefix: c.Prefix, AccessKey: c.AccessKey, SecretKey: c.SecretKey, GuestPath: in.GuestPath}
	op := proto.Operation{ID: id + "/" + proto.ActionUpdateS3Mount + "/" + randHex(4), Action: proto.ActionUpdateS3Mount, InstanceID: id, Spec: &spec, S3Mount: mount}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue S3 mount")
		return
	}
	s.audit(r, "instance.s3.mount", id, in.GuestPath, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "guest_path": in.GuestPath, "queued": true, "restart_required": inst.State == proto.StateRunning})
}

func (s *Server) unmountS3(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.Spec.S3MountPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "unchanged": true})
		return
	}
	previous := inst
	inst.Spec.S3MountPath = ""
	inst.Spec.S3ConnectionID = ""
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save S3 mount setting")
		return
	}
	spec := inst.Spec
	op := proto.Operation{ID: id + "/" + proto.ActionUpdateS3Mount + "/" + randHex(4), Action: proto.ActionUpdateS3Mount, InstanceID: id, Spec: &spec, UnmountS3: true}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, "could not queue S3 unmount")
		return
	}
	s.audit(r, "instance.s3.unmount", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "queued": true, "restart_required": inst.State == proto.StateRunning})
}

var apiInstanceID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (s *Server) instanceLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	f, err := os.Open(filepath.Join(s.LogDir, id+".log"))
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]string{"id": id, "logs": "No logs yet."})
			return
		}
		fail(w, http.StatusInternalServerError, "cannot read instance logs")
		return
	}
	defer f.Close()
	const maxTail = int64(128 << 10)
	info, err := f.Stat()
	if err != nil {
		fail(w, http.StatusInternalServerError, "cannot stat instance logs")
		return
	}
	offset := info.Size() - maxTail
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		fail(w, http.StatusInternalServerError, "cannot seek instance logs")
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTail))
	if err != nil {
		fail(w, http.StatusInternalServerError, "cannot read instance logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": inst.ID, "logs": string(data)})
}

func extractTaggedLog(logs, service, file string) (string, bool) {
	if strings.TrimSpace(logs) == "" {
		return "", false
	}
	markers := []string{"# " + service + "/" + file + "\n"}
	if file == "error.log" {
		markers = append(markers, "# "+service+"/error.log\n", "# log/"+service+".log\n")
	}
	for _, marker := range markers {
		start := strings.Index(logs, marker)
		if start < 0 {
			continue
		}
		start += len(marker)
		section := logs[start:]
		if end := strings.Index(section, "\n# "); end >= 0 {
			section = section[:end]
		}
		return strings.TrimSpace(section), true
	}
	return "", false
}

func (s *Server) wafErrorLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	s.usageMu.RLock()
	services := append([]proto.ServiceStatus(nil), s.services[id]...)
	s.usageMu.RUnlock()
	var chunks []string
	for _, service := range services {
		if service.Name != "nginx" {
			continue
		}
		if part, ok := extractTaggedLog(service.Logs, "nginx", "error.log"); ok && part != "" && part != "(empty)" {
			chunks = append(chunks, part)
		}
		if part, ok := extractTaggedLog(service.Logs, "nginx", "modsec_audit.log"); ok && part != "" && part != "(empty)" {
			chunks = append(chunks, "--- modsec_audit.log ---\n"+part)
		}
		if len(chunks) == 0 {
			if raw := strings.TrimSpace(service.Logs); raw != "" && !strings.Contains(raw, "(empty)") {
				chunks = append(chunks, raw)
			}
		}
		if len(chunks) == 0 {
			writeJSON(w, http.StatusOK, map[string]string{"id": id, "logs": "Nginx error log is empty. Generate HTTP traffic through this VPS, then wait for the next worker heartbeat."})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": id, "logs": strings.Join(chunks, "\n\n")})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "logs": "Nginx is not currently reporting service logs. Start Nginx and wait for a worker heartbeat."})
}

var apiServiceName = regexp.MustCompile(`^[A-Za-z0-9_.@+-]{1,128}$`)

func (s *Server) serviceControl(w http.ResponseWriter, r *http.Request) {
	id, name := r.PathValue("id"), r.PathValue("name")
	if !apiInstanceID.MatchString(id) || !apiServiceName.MatchString(name) || name == "." || name == ".." {
		fail(w, http.StatusBadRequest, "invalid VPS or service name")
		return
	}
	var in struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || (in.Action != "start" && in.Action != "stop" && in.Action != "restart") {
		fail(w, http.StatusBadRequest, "action must be start, stop, or restart")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running to control a service")
		return
	}
	s.usageMu.RLock()
	services := append([]proto.ServiceStatus(nil), s.services[id]...)
	s.usageMu.RUnlock()
	known := false
	for _, service := range services {
		if service.Name == name {
			known = true
			break
		}
	}
	if !known {
		fail(w, http.StatusNotFound, "enabled application service not found")
		return
	}
	op := proto.Operation{ID: id + "/" + proto.ActionServiceControl + "/" + randHex(4), Action: proto.ActionServiceControl, InstanceID: id, ServiceName: name, ServiceAction: in.Action}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		fail(w, http.StatusInternalServerError, "could not queue service action")
		return
	}
	s.audit(r, "instance.service."+in.Action, id, name, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "service": name, "action": in.Action, "queued": true})
}

func (s *Server) serviceErrorLog(w http.ResponseWriter, r *http.Request) {
	id, name := r.PathValue("id"), r.PathValue("name")
	if !apiInstanceID.MatchString(id) || !apiServiceName.MatchString(name) {
		fail(w, http.StatusBadRequest, "invalid VPS or service name")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	s.usageMu.RLock()
	services := append([]proto.ServiceStatus(nil), s.services[id]...)
	s.usageMu.RUnlock()
	for _, service := range services {
		if service.Name != name {
			continue
		}
		if part, ok := extractTaggedLog(service.Logs, name, "error.log"); ok {
			if part == "" || part == "(empty)" {
				part = "The service error log is empty."
			}
			writeJSON(w, http.StatusOK, map[string]string{"service": name, "logs": part})
			return
		}
		if strings.TrimSpace(service.Logs) != "" {
			writeJSON(w, http.StatusOK, map[string]string{"service": name, "logs": strings.TrimSpace(service.Logs)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"service": name, "logs": "No error.log entries have been collected for this service yet. Wait for the next worker heartbeat."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"service": name, "logs": "Service is not reporting logs. Start it and wait for a worker heartbeat."})
}

var serviceCatalog = map[string]bool{
	"wildfly": true, "tomcat": true, "nginx": true, "apache": true, "mysql": true, "mariadb": true, "postgresql": true, "redis": true,
	"php": true, "nodejs": true, "python": true, "wordpress": true, "joomla": true, "owasp-waf": true, "haproxy": true, "memcached": true,
	"supervisor": true, "git": true, "composer": true, "golang": true, "java": true, "ruby": true, "build-tools": true, "sqlite": true,
	"certbot": true, "rsync": true,
	"docker": true, "podman": true, "buildah": true, "skopeo": true, "kubectl": true, "helm": true, "terraform": true, "ansible": true,
	"fail2ban": true, "ufw": true, "wireguard": true, "openvpn": true, "nmap": true, "tcpdump": true, "mtr": true, "iperf3": true, "clamav": true,
	"netdata": true, "node-exporter": true, "collectd": true, "rabbitmq": true,
	"caddy": true, "varnish": true, "squid": true,
	"rclone": true, "restic": true, "awscli": true,
	"jq": true, "httpie": true, "htop": true, "tmux": true, "vim": true, "neovim": true, "zip-tools": true, "tree": true, "cmake": true,
	"ripgrep": true, "fd": true, "bat": true, "ncdu": true, "sysstat": true, "dns-tools": true, "apache-utils": true, "zsh": true, "fish": true,
}

func (s *Server) installService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid VPS ID")
		return
	}
	var in struct {
		ServiceID string `json:"service_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || !serviceCatalog[in.ServiceID] {
		fail(w, http.StatusBadRequest, "unknown service catalog item")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running to install a service")
		return
	}
	if inst.Spec.ProtectionMode == nil || *inst.Spec.ProtectionMode {
		fail(w, http.StatusConflict, "disable Protection Mode in VPS Details before installing packages")
		return
	}
	s.usageMu.RLock()
	state := s.serviceInstalls[id][in.ServiceID]
	s.usageMu.RUnlock()
	if state == "INSTALLING" || state == "UNINSTALLING" || state == "UNINSTALL_FAILED" {
		fail(w, http.StatusConflict, "wait for the current service change to finish")
		return
	}
	if state == "INSTALLED" {
		fail(w, http.StatusConflict, "service is already installed")
		return
	}
	op := proto.Operation{ID: id + "/" + proto.ActionInstallService + "/" + randHex(4), Action: proto.ActionInstallService, InstanceID: id, ServiceID: in.ServiceID}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		fail(w, http.StatusInternalServerError, "could not queue service installation")
		return
	}
	s.usageMu.Lock()
	if s.serviceInstalls[id] == nil {
		s.serviceInstalls[id] = map[string]string{}
	}
	s.serviceInstalls[id][in.ServiceID] = "INSTALLING"
	s.usageMu.Unlock()
	s.audit(r, "instance.service.install", id, in.ServiceID, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "service_id": in.ServiceID, "queued": true})
}

func (s *Server) uninstallService(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid VPS ID")
		return
	}
	var in struct {
		ServiceID string `json:"service_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || !serviceCatalog[in.ServiceID] || in.ServiceID == "python" {
		fail(w, http.StatusBadRequest, "unknown service or service cannot be safely uninstalled from CloFix")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running to uninstall a service")
		return
	}
	if inst.Spec.ProtectionMode == nil || *inst.Spec.ProtectionMode {
		fail(w, http.StatusConflict, "disable Protection Mode in VPS Details before uninstalling packages")
		return
	}
	s.usageMu.RLock()
	state := s.serviceInstalls[id][in.ServiceID]
	s.usageMu.RUnlock()
	if state != "INSTALLED" && state != "FAILED" && state != "UNINSTALL_FAILED" {
		fail(w, http.StatusConflict, "service is not installed or is already changing state")
		return
	}
	op := proto.Operation{ID: id + "/" + proto.ActionUninstallService + "/" + randHex(4), Action: proto.ActionUninstallService, InstanceID: id, ServiceID: in.ServiceID}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		fail(w, http.StatusInternalServerError, "could not queue service uninstall")
		return
	}
	s.usageMu.Lock()
	if s.serviceInstalls[id] == nil {
		s.serviceInstalls[id] = map[string]string{}
	}
	s.serviceInstalls[id][in.ServiceID] = "UNINSTALLING"
	s.usageMu.Unlock()
	s.audit(r, "instance.service.uninstall", id, in.ServiceID, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "service_id": in.ServiceID, "queued": true})
}

type createReq struct {
	Spec         proto.InstanceSpec `json:"spec"`
	WorkerID     string             `json:"worker_id"` // empty = automatic placement
	BackupID     string             `json:"backup_id,omitempty"`
	RootPassword string             `json:"root_password,omitempty"`
	GeneratePEM  bool               `json:"generate_pem,omitempty"`
	SSHKeyID     string             `json:"ssh_key_id,omitempty"`
	AuthMethod   string             `json:"auth_method,omitempty"` // key | pam | both | none (ConnectX-only)
}

const (
	sshPortBase         = proto.HostSSHBase
	sshPortCount        = proto.HostSSHCount
	customHostPortBase  = proto.HostCustomBase
	customHostPortCount = proto.HostCustomCount
)

func (s *Server) addPortMapping(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GuestPort int    `json:"guest_port"`
		Protocol  string `json:"protocol"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if in.GuestPort < 1 || in.GuestPort > 65535 || (in.Protocol != "tcp" && in.Protocol != "udp") {
		fail(w, http.StatusBadRequest, "protocol must be tcp or udp and guest_port must be between 1 and 65535")
		return
	}
	if in.Protocol == "tcp" && (in.GuestPort == 22 || in.GuestPort == 80 || in.GuestPort == 443) {
		fail(w, http.StatusConflict, "guest ports 22, 80, and 443 already have standard mappings")
		return
	}
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	instances, _ := s.Store.ListInstances()
	used := make(map[int]bool)
	for _, existing := range instances {
		for _, mapping := range existing.Spec.PortMappings {
			used[mapping.HostPort] = true
			if existing.ID == id && mapping.GuestPort == in.GuestPort && mapping.Protocol == in.Protocol {
				fail(w, http.StatusConflict, "this guest port is already mapped")
				return
			}
		}
	}
	var hostPort int
	for p := customHostPortBase; p < customHostPortBase+customHostPortCount; p++ {
		if !used[p] {
			hostPort = p
			break
		}
	}
	if hostPort == 0 {
		fail(w, http.StatusServiceUnavailable, "custom host port range is full")
		return
	}
	mapping := proto.PortMapping{Protocol: in.Protocol, GuestPort: in.GuestPort, HostPort: hostPort}
	inst.Spec.PortMappings = append(inst.Spec.PortMappings, mapping)
	if err := s.savePortMappings(inst, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "instance.port.add", id, fmt.Sprintf("%s %d:%d", in.Protocol, hostPort, in.GuestPort), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "mapping": mapping, "address": fmt.Sprintf("localhost:%d", hostPort)})
}

func (s *Server) setManagedPortPublish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || in.Enabled == nil {
		fail(w, http.StatusBadRequest, "enabled boolean is required")
		return
	}
	s.writeManagedPortPublish(w, r, *in.Enabled)
}

func (s *Server) deleteManagedPortPublish(w http.ResponseWriter, r *http.Request) {
	s.writeManagedPortPublish(w, r, false)
}

func (s *Server) writeManagedPortPublish(w http.ResponseWriter, r *http.Request, enabled bool) {
	id := r.PathValue("id")
	guestPort, err := strconv.Atoi(r.PathValue("guestPort"))
	if !apiInstanceID.MatchString(id) || err != nil || (guestPort != 22 && guestPort != 80 && guestPort != 443) {
		fail(w, http.StatusBadRequest, "guestPort must be 22, 80, or 443")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.Spec.SSHPort <= 0 {
		fail(w, http.StatusConflict, "instance has no managed host ports assigned")
		return
	}
	if !proto.SetManagedPublished(&inst.Spec, guestPort, enabled) {
		fail(w, http.StatusBadRequest, "guestPort must be 22, 80, or 443")
		return
	}
	if err := s.savePortMappings(inst, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	action := "instance.port.managed.publish"
	if !enabled {
		action = "instance.port.managed.unpublish"
	}
	s.audit(r, action, id, strconv.Itoa(guestPort), nil)
	hostPort := inst.Spec.SSHPort
	switch guestPort {
	case 80:
		hostPort = proto.HostHTTPPort(inst.Spec.SSHPort)
	case 443:
		hostPort = proto.HostHTTPSPort(inst.Spec.SSHPort)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id": id, "guest_port": guestPort, "host_port": hostPort, "published": enabled,
	})
}

func (s *Server) updatePortMapping(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GuestPort int    `json:"guest_port"`
		Protocol  string `json:"protocol"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	in.Protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	id := r.PathValue("id")
	hostPort, err := strconv.Atoi(r.PathValue("hostPort"))
	if !apiInstanceID.MatchString(id) || err != nil || hostPort < customHostPortBase || hostPort >= customHostPortBase+customHostPortCount {
		fail(w, http.StatusBadRequest, "invalid instance or host port")
		return
	}
	if in.GuestPort < 1 || in.GuestPort > 65535 || (in.Protocol != "tcp" && in.Protocol != "udp") {
		fail(w, http.StatusBadRequest, "protocol must be tcp or udp and guest_port must be between 1 and 65535")
		return
	}
	if in.Protocol == "tcp" && (in.GuestPort == 22 || in.GuestPort == 80 || in.GuestPort == 443) {
		fail(w, http.StatusConflict, "guest ports 22, 80, and 443 already have standard mappings")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	found := false
	for i, mapping := range inst.Spec.PortMappings {
		if mapping.HostPort != hostPort {
			continue
		}
		found = true
		for j, other := range inst.Spec.PortMappings {
			if i == j {
				continue
			}
			if other.GuestPort == in.GuestPort && other.Protocol == in.Protocol {
				fail(w, http.StatusConflict, "this guest port is already mapped")
				return
			}
		}
		inst.Spec.PortMappings[i] = proto.PortMapping{Protocol: in.Protocol, GuestPort: in.GuestPort, HostPort: hostPort}
		break
	}
	if !found {
		fail(w, http.StatusNotFound, "port mapping not found")
		return
	}
	if err := s.savePortMappings(inst, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "instance.port.update", id, fmt.Sprintf("%s %d:%d", in.Protocol, hostPort, in.GuestPort), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "mapping": proto.PortMapping{Protocol: in.Protocol, GuestPort: in.GuestPort, HostPort: hostPort}, "address": fmt.Sprintf("localhost:%d", hostPort)})
}

func (s *Server) deletePortMapping(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hostPort, err := strconv.Atoi(r.PathValue("hostPort"))
	if !apiInstanceID.MatchString(id) || err != nil || hostPort < customHostPortBase || hostPort >= customHostPortBase+customHostPortCount {
		fail(w, http.StatusBadRequest, "invalid instance or host port")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	filtered := make([]proto.PortMapping, 0, len(inst.Spec.PortMappings))
	removed := false
	for _, mapping := range inst.Spec.PortMappings {
		if mapping.HostPort == hostPort {
			removed = true
			continue
		}
		filtered = append(filtered, mapping)
	}
	if !removed {
		fail(w, http.StatusNotFound, "port mapping not found")
		return
	}
	inst.Spec.PortMappings = filtered
	if err := s.savePortMappings(inst, id); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "instance.port.delete", id, strconv.Itoa(hostPort), nil)
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "removed": strconv.Itoa(hostPort)})
}

func (s *Server) savePortMappings(inst store.Instance, id string) error {
	previous, err := s.Store.GetInstance(id)
	if err != nil {
		return err
	}
	if err := s.Store.SaveInstance(inst); err != nil {
		return err
	}
	spec := inst.Spec
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + proto.ActionUpdatePorts + "/" + randHex(4), Action: proto.ActionUpdatePorts, InstanceID: id, Spec: &spec}); err != nil {
		_ = s.Store.SaveInstance(previous)
		return err
	}
	return nil
}

func validSSHPublicKey(key string) bool {
	if len(key) == 0 || len(key) > 8192 || strings.ContainsAny(key, "\r\n") {
		return false
	}
	fields := strings.Fields(key)
	if len(fields) < 2 {
		return false
	}
	switch fields[0] {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		_, err := base64.StdEncoding.DecodeString(fields[1])
		return err == nil
	default:
		return false
	}
}

func (s *Server) createInstance(w http.ResponseWriter, r *http.Request) {
	if r.Context().Value(quotaLockKey{}) != true {
		s.quotaMu.Lock()
		defer s.quotaMu.Unlock()
	}
	if e := s.checkQuota("instances", 1); e != nil {
		fail(w, 403, e.Error())
		return
	}

	var in createReq
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, 400, "invalid json")
		return
	}
	sp := in.Spec
	if in.BackupID != "" {
		s.usageMu.RLock()
		backup, ok := s.backups[in.BackupID]
		s.usageMu.RUnlock()
		if !ok || backup.State != "READY" {
			fail(w, http.StatusNotFound, "ready backup not found")
			return
		}
		if in.WorkerID == "" {
			in.WorkerID = backup.WorkerID
		}
		if in.WorkerID != backup.WorkerID {
			fail(w, http.StatusConflict, "backup is still on worker "+backup.WorkerID+"; POST /api/backups/"+backup.ID+"/migrate with target worker_id first")
			return
		}
		sp.BackupID = backup.ID
		sp.Image.Name, sp.Image.Version = restoreImage(backup.Image)
	}
	if err := applyUserData(&sp); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if tags, err := normalizeTags(sp.Tags); err != nil {
		fail(w, 400, err.Error())
		return
	} else {
		sp.Tags = tags
	}
	sp.SecondaryIPs = nil
	if sp.ProtectionMode == nil {
		enabled := true
		sp.ProtectionMode = &enabled
	}
	if sp.Image.Name == "" {
		sp.Image.Name = "ubuntu"
	}
	if sp.Image.Name == "ubuntu" && sp.Image.Version == "" {
		sp.Image.Version = "24.04"
	}
	if sp.Image.Name == "" || sp.Image.Version == "" || sp.RAMMB <= 0 || sp.CPU <= 0 || sp.DiskMB <= 0 || sp.DiskMB > 1<<30 {
		fail(w, 400, "spec requires image.name, ram_mb, cpu, disk_mb")
		return
	}
	if host := strings.TrimSpace(sp.Hostname); host != "" {
		label := dnsLabel(host)
		if label == "" {
			fail(w, 400, "VPS name must be a hostname-safe label (letters, digits, hyphen)")
			return
		}
		sp.Hostname = label
	} else {
		sp.Hostname = ""
	}
	auth := strings.ToLower(strings.TrimSpace(in.AuthMethod))
	if auth == "" {
		auth = "none"
	}
	if auth != "key" && auth != "pam" && auth != "both" && auth != "none" {
		fail(w, 400, "auth_method must be key, pam, both, or none")
		return
	}
	generatedPEM := ""
	if auth != "none" {
		if in.SSHKeyID != "" {
			saved, ok := s.lookupSSHKeyFor(r, in.SSHKeyID)
			if !ok {
				fail(w, 400, "selected PEM key was not found")
				return
			}
			sp.SSHAuthorizedKey = saved.PublicKey
		}
		if in.GeneratePEM {
			pub, priv, err := generateEd25519PEM("clofix-" + time.Now().Format("20060102"))
			if err != nil {
				fail(w, 500, "could not generate PEM key")
				return
			}
			sp.SSHAuthorizedKey, generatedPEM = pub, priv
		}
		if auth == "pam" || auth == "both" {
			if !validRootPassword(in.RootPassword) {
				fail(w, 400, "PAM auth requires an 8–128 character root password without line breaks or colons")
				return
			}
			sp.PasswordAuth = true
		}
		if auth != "pam" && !validSSHPublicKey(sp.SSHAuthorizedKey) {
			fail(w, 400, "a valid single-line SSH public key is required")
			return
		}
		if auth == "pam" && !validSSHPublicKey(sp.SSHAuthorizedKey) {
			sp.SSHAuthorizedKey = ""
		}
	} else {
		sp.SSHAuthorizedKey = ""
		sp.PasswordAuth = false
		in.GeneratePEM = false
	}
	if sp.SwapMB == nil {
		swapMB := proto.DefaultSwapMB
		sp.SwapMB = &swapMB
	}
	if *sp.SwapMB < 0 {
		fail(w, http.StatusBadRequest, "swap_mb cannot be negative")
		return
	}
	if e := s.checkStorage(sp.DiskMB<<20, false); e != nil {
		fail(w, 403, e.Error())
		return
	}
	req := scheduler.Request{RAM: uint64(sp.RAMMB) << 20, Swap: uint64(proto.SwapLimitMB(sp)) << 20, Disk: uint64(sp.DiskMB) << 20, CPU: sp.CPU}

	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	ws, _ := s.Store.ListWorkers()
	var cands []scheduler.Candidate
	for _, wk := range ws {
		if in.WorkerID != "" && wk.ID != in.WorkerID {
			continue
		}
		cands = append(cands, scheduler.Candidate{ID: wk.ID, Active: wk.Status == "active", Draining: wk.Status == "draining", LastHeartbeat: wk.LastHeartbeat, Capacity: wk.Capacity})
	}
	dec, err := scheduler.Place(cands, req, s.Sched, time.Now())
	method := "automatic"
	if in.WorkerID != "" {
		method = "manual"
	}
	if err != nil {
		s.audit(r, "instance.create", "", "rejected: no capacity", nil)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "placement": dec.Explain})
		return
	}
	instances, _ := s.Store.ListInstances()
	if _, err = s.resolveVPCID(sp.VPCID); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if !s.reserveNetwork(&sp, instances) {
		fail(w, http.StatusServiceUnavailable, "SSH port range is full (100 VPS limit in this development setup)")
		return
	}
	inst := store.Instance{ID: "vps-" + randHex(6), AccountID: s.stampAccount(principalFrom(r)), WorkerID: dec.WorkerID, State: proto.StateProvisioning, PlacementMethod: method, Spec: sp, Created: time.Now()}
	s.Store.SaveInstance(inst)
	// reserve capacity until the worker's next heartbeat reports real numbers
	if wk, err := s.Store.GetWorker(dec.WorkerID); err == nil {
		wk.Capacity.RAMCommitted += req.RAM
		wk.Capacity.SwapCommitted += req.Swap
		wk.Capacity.DiskCommitted += req.Disk
		wk.Capacity.CPUAllocated += req.CPU
		s.Store.UpsertWorker(wk)
	}
	s.Store.QueueOp(dec.WorkerID, proto.Operation{ID: inst.ID + "/create/" + randHex(4), Action: proto.ActionCreate, InstanceID: inst.ID, Spec: &sp, RootPassword: in.RootPassword})
	s.audit(r, "instance.create", inst.ID, "ok", nil)
	if generatedPEM != "" && sp.SSHAuthorizedKey != "" {
		keyName := strings.TrimSpace(sp.Hostname)
		if keyName == "" {
			keyName = "FileVPS " + inst.ID
		}
		key := sshPEMKey{ID: "pem-" + randHex(6), AccountID: inst.AccountID, Name: keyName, PublicKey: sp.SSHAuthorizedKey, Created: time.Now().UTC()}
		s.sshKeys.Lock()
		s.sshKeys.Keys[key.ID] = key
		_ = s.sshKeys.save()
		s.sshKeys.Unlock()
		writeJSON(w, 201, map[string]any{"instance": inst, "placement": dec.Explain, "pem": generatedPEM, "password_auth": sp.PasswordAuth, "key": key})
		return
	}
	writeJSON(w, 201, map[string]any{"instance": inst, "placement": dec.Explain, "pem": generatedPEM, "password_auth": sp.PasswordAuth})
}

func (s *Server) instanceOp(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if action == proto.ActionDelete {
			s.placeMu.Lock()
			defer s.placeMu.Unlock()
		}
		id := r.PathValue("id")
		inst, err := s.Store.GetInstance(id)
		if err != nil {
			fail(w, 404, "instance not found")
			return
		}
		if inst.State == proto.StateDeleting {
			fail(w, http.StatusConflict, "VPS is deleting")
			return
		}
		if inst.State == proto.StateStarting || inst.State == proto.StateStopping || inst.State == proto.StateRestarting {
			fail(w, http.StatusConflict, "VPS is already changing state")
			return
		}
		previousState := inst.State
		if action == proto.ActionStop && inst.Spec.StopProtection {
			fail(w, http.StatusConflict, "VPS Stop Protection is enabled; turn it off before stopping")
			return
		}
		if action == proto.ActionDelete {
			if inst.Spec.DeleteProtection {
				fail(w, http.StatusConflict, "VPS Delete Protection is enabled; disable it in VPS Details first")
				return
			}
			volumes, _ := s.Store.ListVolumes()
			for _, volume := range volumes {
				if volume.InstanceID == inst.ID {
					fail(w, http.StatusConflict, "detach persistent volumes before deleting this VPS")
					return
				}
			}
			inst.State = proto.StateDeleting
		} else if action == proto.ActionStart {
			inst.State = proto.StateStarting
		} else if action == proto.ActionStop {
			inst.State = proto.StateStopping
		} else if action == proto.ActionRestart {
			inst.State = proto.StateRestarting
		}
		if err := s.Store.SaveInstance(inst); err != nil {
			fail(w, http.StatusInternalServerError, "could not update VPS status")
			return
		}
		if action == proto.ActionStart || action == proto.ActionStop || action == proto.ActionRestart {
			s.noteLifecyclePending(id, inst.State)
		}
		if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + action + "/" + randHex(4), Action: action, InstanceID: id}); err != nil {
			inst.State = previousState
			_ = s.Store.SaveInstance(inst)
			s.clearLifecyclePending(id)
			fail(w, http.StatusInternalServerError, "could not queue VPS action")
			return
		}
		s.audit(r, "instance."+action, id, "queued", nil)
		writeJSON(w, 202, map[string]string{"id": id, "queued": action})
	}
}

func (s *Server) retryInstance(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SSHPublicKey string `json:"ssh_authorized_key"`
	}
	if r.Body != nil {
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in)
	}
	id := r.PathValue("id")
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State != proto.StateFailed {
		fail(w, http.StatusConflict, "only failed instances can be retried")
		return
	}
	wk, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "assigned worker is not active")
		return
	}
	if inst.Spec.SSHAuthorizedKey == "" {
		if !validSSHPublicKey(in.SSHPublicKey) {
			fail(w, http.StatusBadRequest, "paste a valid SSH public key before retrying")
			return
		}
		inst.Spec.SSHAuthorizedKey = in.SSHPublicKey
	}
	if inst.Spec.ProtectionMode == nil {
		enabled := true
		inst.Spec.ProtectionMode = &enabled
	}
	if inst.Spec.SwapMB == nil {
		swapMB := proto.DefaultSwapMB
		inst.Spec.SwapMB = &swapMB
	}
	if inst.Spec.IPAddress == "" || inst.Spec.SSHPort == 0 {
		instances, _ := s.Store.ListInstances()
		if !s.reserveNetwork(&inst.Spec, instances) {
			fail(w, http.StatusServiceUnavailable, "SSH port range is full")
			return
		}
	}
	inst.State, inst.Error = proto.StateProvisioning, ""
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "cannot update instance")
		return
	}
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/create/" + randHex(4), Action: proto.ActionCreate, InstanceID: id, Spec: &inst.Spec}); err != nil {
		inst.State, inst.Error = proto.StateFailed, "could not queue retry"
		s.Store.SaveInstance(inst)
		fail(w, http.StatusInternalServerError, "could not queue retry")
		return
	}
	s.audit(r, "instance.retry", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id, "queued": "retry"})
}

// ---------------- worker API ----------------

func (s *Server) WorkerHandler() http.Handler {
	mux := http.NewServeMux()
	// Public preflight: worker checks license capacity before enroll/connect.
	mux.HandleFunc("GET /v1/worker-capacity", s.publicInstallationBootstrap)
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/heartbeat", s.heartbeat)
	s.databaseWorkerRoutes(mux)
	s.kubernetesWorkerRoutes(mux)
	s.dockerWorkerRoutes(mux)
	s.sshSecureWorkerRoutes(mux)
	return mux
}

// rateLimited allows 5 failed enrollments per source IP per 10 minutes.
func (s *Server) rateLimited(ip string) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	var keep []time.Time
	for _, t := range s.failures[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	s.failures[ip] = keep
	return len(keep) >= 5
}

func (s *Server) completeVolumeOperation(workerID, volumeID, action string, result proto.OpResult) {
	v, err := s.Store.GetVolume(volumeID)
	if err != nil || v.WorkerID != workerID {
		return
	}
	if action == "create" {
		if result.OK {
			v.State, v.Error = "READY", ""
		} else {
			v.State, v.Error = "FAILED", result.Error
		}
		_ = s.Store.SaveVolume(v)
		s.Store.Audit(workerID, "volume.create.result", volumeID, map[bool]string{true: "ready", false: result.Error}[result.OK])
	} else if action == "delete" {
		if result.OK {
			_ = s.Store.DeleteVolume(volumeID)
		} else {
			v.State, v.Error = "READY", result.Error
			_ = s.Store.SaveVolume(v)
		}
		s.Store.Audit(workerID, "volume.delete.result", volumeID, map[bool]string{true: "deleted", false: result.Error}[result.OK])
	}
}

func (s *Server) completeVolumeAttachment(workerID, instanceID, volumeID string, result proto.OpResult) {
	v, err := s.Store.GetVolume(volumeID)
	if err != nil || v.WorkerID != workerID {
		return
	}
	inst, err := s.Store.GetInstance(instanceID)
	if err != nil || inst.WorkerID != workerID {
		return
	}
	if result.OK {
		if v.State == "ATTACHING" {
			v.State = "ATTACHED"
		} else if v.State == "DETACHING" {
			v.State, v.InstanceID, v.GuestPath = "READY", "", ""
		}
		v.Error = ""
	} else {
		v.Error = result.Error
		if v.State == "ATTACHING" {
			v.State, v.InstanceID, v.GuestPath = "READY", "", ""
			mounts := make([]proto.StorageMount, 0, len(inst.Spec.StorageMounts))
			for _, m := range inst.Spec.StorageMounts {
				if m.ID != volumeID {
					mounts = append(mounts, m)
				}
			}
			inst.Spec.StorageMounts = mounts
			_ = s.Store.SaveInstance(inst)
			_ = s.Store.QueueOp(workerID, proto.Operation{ID: instanceID + "/" + proto.ActionUpdateStorageMounts + "/rollback/" + randHex(4), Action: proto.ActionUpdateStorageMounts, InstanceID: instanceID, Spec: &inst.Spec, VolumeID: volumeID})
		} else if v.State == "DETACHING" {
			v.State = "ATTACHED"
			found := false
			for _, m := range inst.Spec.StorageMounts {
				if m.ID == volumeID {
					found = true
				}
			}
			if !found {
				inst.Spec.StorageMounts = append(inst.Spec.StorageMounts, proto.StorageMount{ID: volumeID, GuestPath: v.GuestPath})
				_ = s.Store.SaveInstance(inst)
			}
			_ = s.Store.QueueOp(workerID, proto.Operation{ID: instanceID + "/" + proto.ActionUpdateStorageMounts + "/rollback/" + randHex(4), Action: proto.ActionUpdateStorageMounts, InstanceID: instanceID, Spec: &inst.Spec, VolumeID: volumeID})
		}
	}
	_ = s.Store.SaveVolume(v)
	s.Store.Audit(workerID, "volume.mount.result", volumeID, map[bool]string{true: "ok", false: result.Error}[result.OK])
}

func (s *Server) noteFail(ip string) {
	s.failMu.Lock()
	s.failures[ip] = append(s.failures[ip], time.Now())
	s.failMu.Unlock()
}

func (s *Server) controllerInstallationID() string {
	if s.license == nil {
		return ""
	}
	s.license.Lock()
	defer s.license.Unlock()
	return strings.TrimSpace(s.license.InstallationID)
}

func (s *Server) matchWorkerInstallationID(got string) error {
	want := s.controllerInstallationID()
	got = strings.TrimSpace(got)
	if want == "" {
		return fmt.Errorf("controller Installation ID is not ready")
	}
	if got == "" {
		return fmt.Errorf("worker Installation ID required (rebuild/enroll with ctl-… from Settings → License)")
	}
	if got != want {
		return fmt.Errorf("worker Installation ID does not match this controller")
	}
	return nil
}

// workerCapacitySnapshot reports license worker slots for pre-connect checks.
// admit is true only when a valid license allows at least one more non-revoked worker.
func (s *Server) workerCapacitySnapshot() map[string]any {
	used, _ := s.quotaUsed("workers")
	out := map[string]any{
		"used":      used,
		"limit":     int64(0),
		"available": int64(0),
		"admit":     false,
		"reason":    "",
	}
	p, err := s.licensedPlan()
	if err != nil {
		out["reason"] = err.Error()
		return out
	}
	limit := quotaLimit(p, "workers")
	out["limit"] = limit
	if limit < 0 {
		out["available"] = int64(-1)
		out["admit"] = true
		return out
	}
	avail := limit - used
	if avail < 0 {
		avail = 0
	}
	out["available"] = avail
	if avail >= 1 {
		out["admit"] = true
	} else {
		out["reason"] = fmt.Sprintf("license worker limit reached: used %d, limit %d", used, limit)
	}
	return out
}

func (s *Server) publicInstallationBootstrap(w http.ResponseWriter, r *http.Request) {
	id := s.controllerInstallationID()
	writeJSON(w, 200, map[string]any{
		"installation_id": id,
		"workers":         s.workerCapacitySnapshot(),
	})
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	s.quotaMu.Lock()
	defer s.quotaMu.Unlock()

	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.rateLimited(ip) {
		fail(w, 429, "too many failed attempts")
		return
	}
	var in proto.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		fail(w, 400, "invalid json")
		return
	}
	// Installation ID + worker license limit before consuming the one-time token.
	if err := s.matchWorkerInstallationID(in.InstallationID); err != nil {
		s.noteFail(ip)
		s.Store.Audit("worker", "enroll", ip, "installation_mismatch")
		fail(w, 403, err.Error())
		return
	}
	if e := s.checkQuota("workers", 1); e != nil {
		s.Store.Audit("worker", "enroll", ip, "quota_denied")
		fail(w, 403, e.Error())
		return
	}
	if err := s.Store.ConsumeToken(hashToken(in.Token), time.Now()); err != nil {
		s.noteFail(ip)
		s.Store.Audit("worker", "enroll", ip, "denied")
		fail(w, 403, store.ErrTokenInvalid.Error())
		return
	}
	id := "wrk-" + randHex(6)
	cert, err := s.CA.SignWorkerCSR([]byte(in.CSRPEM), id, 90*24*time.Hour)
	if err != nil {
		fail(w, 400, "bad CSR")
		return
	}
	installID := s.controllerInstallationID()
	s.Store.UpsertWorker(store.Worker{ID: id, Hostname: in.Hostname, Status: "pending", Version: in.Version, InstallationID: installID, Capacity: in.Capacity, LastHeartbeat: time.Now()})
	s.Store.Audit("worker", "enroll", id, "ok")
	writeJSON(w, 201, proto.EnrollResponse{WorkerID: id, CertPEM: string(cert), CAPEM: string(s.CA.CertPEM), S3MasterAddress: s.S3MasterAddress, InstallationID: installID})
}

func (s *Server) noteLifecyclePending(id, want string) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.lifecyclePending == nil {
		s.lifecyclePending = map[string]lifecycleWait{}
	}
	s.lifecyclePending[id] = lifecycleWait{Want: want, At: time.Now()}
}

func (s *Server) clearLifecyclePending(id string) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	delete(s.lifecyclePending, id)
}

// applyLifecycleHeartbeat keeps optimistic start/stop/restart visible until the
// worker has acknowledged the transition, so a stale pre-op RUNNING heartbeat
// cannot flash Running mid-restart.
func (s *Server) applyLifecycleHeartbeat(id, controllerState, workerState, workerErr string) (string, string) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	wait, pending := s.lifecyclePending[id]
	if !pending {
		// Legacy path: controller already RESTARTING from store (e.g. after admin restart).
		if controllerState == proto.StateRestarting &&
			workerState != proto.StateRunning && workerState != proto.StateFailed {
			return proto.StateRestarting, ""
		}
		return workerState, workerErr
	}
	ackTransition := workerState == wait.Want ||
		(wait.Want == proto.StateRestarting && (workerState == proto.StateStopping || workerState == proto.StateStopped || workerState == proto.StateStarting || workerState == proto.StateRestarting)) ||
		(wait.Want == proto.StateStopping && (workerState == proto.StateStopping || workerState == proto.StateStopped)) ||
		(wait.Want == proto.StateStarting && (workerState == proto.StateStarting || workerState == proto.StateRunning))
	if ackTransition && workerState != proto.StateRunning {
		wait.Acked = true
		s.lifecyclePending[id] = wait
	}
	// Heartbeats can skip transitional states when restart finishes quickly; after
	// a short suppress window, trust terminal worker states even without Ack.
	staleWindow := 4 * time.Second
	switch wait.Want {
	case proto.StateRestarting:
		if workerState == proto.StateFailed {
			delete(s.lifecyclePending, id)
			return proto.StateFailed, workerErr
		}
		if workerState == proto.StateRunning {
			if wait.Acked || time.Since(wait.At) >= staleWindow {
				delete(s.lifecyclePending, id)
				return proto.StateRunning, workerErr
			}
			// Stale heartbeat from before the worker processed restart.
			return proto.StateRestarting, ""
		}
		return proto.StateRestarting, ""
	case proto.StateStopping:
		if workerState == proto.StateFailed {
			delete(s.lifecyclePending, id)
			return proto.StateFailed, workerErr
		}
		if workerState == proto.StateStopped {
			delete(s.lifecyclePending, id)
			return proto.StateStopped, workerErr
		}
		if workerState == proto.StateRunning && !wait.Acked && time.Since(wait.At) < staleWindow {
			return proto.StateStopping, ""
		}
		if workerState == proto.StateRunning {
			// Worker never left running — clear stuck pending.
			delete(s.lifecyclePending, id)
			return proto.StateRunning, workerErr
		}
		return proto.StateStopping, ""
	case proto.StateStarting:
		if workerState == proto.StateFailed {
			delete(s.lifecyclePending, id)
			return proto.StateFailed, workerErr
		}
		if workerState == proto.StateRunning {
			delete(s.lifecyclePending, id)
			return proto.StateRunning, workerErr
		}
		if workerState == proto.StateStopped && !wait.Acked && time.Since(wait.At) < staleWindow {
			return proto.StateStarting, ""
		}
		return proto.StateStarting, ""
	default:
		delete(s.lifecyclePending, id)
		return workerState, workerErr
	}
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		fail(w, 401, "client certificate required")
		return
	}
	id := r.TLS.PeerCertificates[0].Subject.CommonName // identity from our CA-signed cert only
	wk, err := s.Store.GetWorker(id)
	if err != nil || wk.Status == "revoked" {
		fail(w, 403, "worker not authorized")
		return
	}
	var hb proto.Heartbeat
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 10<<20)).Decode(&hb); err != nil {
		fail(w, 400, "invalid json")
		return
	}
	if err := s.matchWorkerInstallationID(hb.InstallationID); err != nil {
		s.Store.Audit("worker", "heartbeat", id, "installation_mismatch")
		fail(w, 403, err.Error())
		return
	}
	wk.Capacity, wk.Version, wk.LastHeartbeat = hb.Capacity, hb.Version, time.Now()
	wk.InstallationID = strings.TrimSpace(hb.InstallationID)
	if wk.Status == "pending" {
		wk.Status = "active" // TODO: gate on policy/health checks and optional admin approval
	}
	s.Store.UpsertWorker(wk)
	for _, reported := range hb.Volumes {
		v, err := s.Store.GetVolume(reported.ID)
		if err != nil || v.WorkerID != id || v.State == "DELETING" {
			continue
		}
		v.UsageBytes = reported.UsageBytes
		if v.State == "CREATING" {
			v.State = "READY"
		}
		_ = s.Store.SaveVolume(v)
	}
	s.usageMu.Lock()
	reportedBackups := make(map[string]bool, len(hb.Backups))
	for _, backup := range hb.Backups {
		if backup.WorkerID != id {
			continue
		}
		reportedBackups[backup.ID] = true
		if old, exists := s.backups[backup.ID]; !exists || old.State != "DELETING" {
			s.backups[backup.ID] = backup
		}
	}
	for backupID, backup := range s.backups {
		if backup.WorkerID == id && backup.State == "DELETING" && !reportedBackups[backupID] {
			delete(s.backups, backupID)
		}
	}
	s.usageMu.Unlock()

	for _, st := range hb.Instances {
		if inst, err := s.Store.GetInstance(st.ID); err == nil && inst.WorkerID == id && inst.State != proto.StateDeleting {
			nextState, nextErr := st.State, st.Error
			nextState, nextErr = s.applyLifecycleHeartbeat(inst.ID, inst.State, nextState, nextErr)
			inst.State, inst.Error = nextState, nextErr
			s.Store.SaveInstance(inst)
			s.usageMu.Lock()
			s.usage[st.ID] = st.Metrics
			s.services[st.ID] = st.Services
			reported := st.ServiceInstalls
			if reported == nil {
				reported = map[string]string{}
			}
			for serviceID, pending := range s.serviceInstalls[st.ID] {
				reportedState := reported[serviceID]
				if pending == "INSTALLING" && reportedState != "INSTALLING" && reportedState != "INSTALLED" && reportedState != "FAILED" {
					reported[serviceID] = pending
				}
				if pending == "UNINSTALLING" && reportedState == "INSTALLED" {
					reported[serviceID] = pending
				}
			}
			s.serviceInstalls[st.ID] = reported
			s.usageMu.Unlock()
		}
	}
	s.recordManagedApps(id, hb.ManagedApps)
	s.recordExecutionProgress(id, hb.ExecutionProgress)
	for _, res := range hb.Results {
		if res.StateGuard != nil {
			s.completeStateGuardResult(id, res)
		}
		if strings.HasPrefix(res.OpID, "managed/") {
			s.completeManaged(id, res)
			continue
		}
		if strings.HasPrefix(res.OpID, "execution/") {
			s.completeExecution(id, res)
			continue
		}
		if strings.HasPrefix(res.OpID, "fileop/") || strings.HasPrefix(res.OpID, "ifileop/") || strings.HasPrefix(res.OpID, "cksfileop/") || strings.HasPrefix(res.OpID, "vpasswd/") {
			s.completeVolumeFileResult(id, res)
			continue
		}
		parts := strings.Split(res.OpID, "/") // instance or volume operation ID
		if len(parts) == 4 && parts[0] == "backup" && (parts[2] == "export" || parts[2] == "import") {
			s.completeVolumeFileResult(id, res)
			continue
		}
		if len(parts) == 4 && parts[0] == "backup" {
			s.usageMu.Lock()
			backup, exists := s.backups[parts[1]]
			if exists && backup.WorkerID == id {
				if parts[2] == "delete" {
					if res.OK {
						delete(s.backups, parts[1])
					} else {
						backup.State, backup.Error = "READY", res.Error
						s.backups[parts[1]] = backup
					}
				} else if !res.OK {
					backup.State, backup.Error = "FAILED", res.Error
					s.backups[parts[1]] = backup
				}
			}
			s.usageMu.Unlock()
			continue
		}
		if len(parts) == 4 && parts[0] == "volume" {
			s.completeVolumeOperation(id, parts[1], parts[2], res)
			continue
		}
		if len(parts) == 4 && parts[1] == proto.ActionUpdateStorageMounts {
			s.completeVolumeAttachment(id, parts[0], parts[2], res)
			continue
		}
		if len(parts) != 3 {
			continue
		}
		inst, err := s.Store.GetInstance(parts[0])
		if err != nil || inst.WorkerID != id {
			continue
		}
		switch {
		case parts[1] == proto.ActionUpdateNetwork:
			s.completeNetworkUpdate(inst, res)
		case res.OK && parts[1] == proto.ActionDelete:
			s.firewall.dropInstance(inst.ID)
			s.dropEFSInstance(inst.ID)
			s.Store.DeleteInstance(inst.ID)
			s.usageMu.Lock()
			delete(s.usage, inst.ID)
			delete(s.services, inst.ID)
			delete(s.serviceInstalls, inst.ID)
			s.usageMu.Unlock()
		case res.OK && parts[1] == proto.ActionServiceControl:
			if strings.HasPrefix(inst.Error, "service action failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case res.OK && parts[1] == proto.ActionInstallService:
			if strings.HasPrefix(inst.Error, "service installation failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case res.OK && parts[1] == proto.ActionUninstallService:
			if strings.HasPrefix(inst.Error, "service uninstall failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case res.OK && parts[1] == proto.ActionUpdateFirewall:
			if strings.HasPrefix(inst.Error, "firewall update failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case res.OK && strings.HasPrefix(parts[1], proto.ActionUpdateWAF+"-"):
			if strings.HasPrefix(inst.Error, "WAF update failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case res.OK && parts[1] == proto.ActionUpdateWAFErrorPages:
			if strings.HasPrefix(inst.Error, "WAF error page update failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case parts[1] == proto.ActionConfigureClusterNode || parts[1] == proto.ActionJoinCluster:
			s.completeClusterServiceOp(parts[0], parts[1], res)
		case res.OK && parts[1] == proto.ActionSetPassword:
			if inst.Error == "password update pending" || strings.HasPrefix(inst.Error, "password update failed:") {
				inst.Error = ""
				_ = s.Store.SaveInstance(inst)
			}
		case !res.OK:
			if parts[1] == proto.ActionSetPassword {
				inst.Error = "password update failed: " + res.Error
				_ = s.Store.SaveInstance(inst)
				_ = s.Store.AuditScoped(inst.AccountID, "", id, "op."+parts[1], inst.ID, "failed", "")
				continue
			} else if parts[1] == proto.ActionServiceControl {
				inst.Error = "service action failed: " + res.Error
			} else if parts[1] == proto.ActionInstallService {
				inst.Error = "service installation failed: " + res.Error
			} else if parts[1] == proto.ActionUninstallService {
				inst.Error = "service uninstall failed: " + res.Error
			} else if parts[1] == proto.ActionUpdatePorts {
				inst.Error = "port mapping update failed: " + res.Error
			} else if parts[1] == proto.ActionUpdateFirewall {
				inst.Error = "firewall update failed: " + res.Error
			} else if parts[1] == proto.ActionUpdateWAFErrorPages {
				inst.Error = "WAF error page update failed: " + res.Error
			} else if strings.HasPrefix(parts[1], proto.ActionUpdateWAF+"-") {
				// The operation ID carries the requested category/value so a failed
				// guest config reload can restore the last controller-known setting.
				fields := strings.Split(strings.TrimPrefix(parts[1], proto.ActionUpdateWAF+"-"), "-")
				if len(fields) == 2 {
					requested, parseErr := strconv.ParseBool(fields[1])
					if parseErr == nil {
						if inst.Spec.OWASPProtection == nil {
							inst.Spec.OWASPProtection = map[string]bool{}
						}
						inst.Spec.OWASPProtection[fields[0]] = !requested
					}
				}
				inst.Error = "WAF update failed: " + res.Error
			} else {
				inst.State, inst.Error = proto.StateFailed, res.Error
			}
			s.Store.SaveInstance(inst)
		}
		_ = s.Store.AuditScoped(inst.AccountID, "", id, "op."+parts[1], inst.ID, map[bool]string{true: "ok", false: "failed"}[res.OK], "")
	}
	s.cacheWorkerLogTails(hb.LogTails)
	s.evaluateAutoLogTails(id)
	ops, _ := s.Store.TakeOps(id)
	databaseOps, acknowledged := s.databaseHeartbeat(id, hb.DatabaseResults, hb.DatabaseStatuses)
	ops = append(ops, databaseOps...)
	kubernetesOps, kubeAck := s.kubernetesHeartbeat(id, hb.KubernetesResults, hb.KubernetesStatuses)
	ops = append(ops, kubernetesOps...)
	dockerOps, dockerAck := s.dockerHeartbeat(id, hb.DockerResults, hb.DockerStatus)
	ops = append(ops, dockerOps...)
	s.recordAllMetricsSnapshots()
	writeJSON(w, 200, proto.HeartbeatResponse{Operations: ops, DatabaseAcknowledged: acknowledged, KubernetesAcknowledged: kubeAck, DockerAcknowledged: dockerAck, S3MasterAddress: s.S3MasterAddress, DNSHosts: s.dnsHostEntries(), DNSResolver: s.dnsResolverForWorkers(), LogSources: s.logSourcesForWorker(id), Firewalls: s.firewallsForWorker(id), EFSShares: s.efsSharesForWorker(id), VRE: s.vreConfigForWorker()})
}
