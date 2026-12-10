// Package proto holds the controller <-> worker wire types.
package proto

import (
	"encoding/json"
	"time"

	db "github.com/clofix/filevps/worker/pkg/database"
	k8s "github.com/clofix/filevps/worker/pkg/kubernetes"

	"github.com/clofix/filevps/worker/pkg/scheduler"
)

const (
	ActionCreate                  = "create"
	ActionStart                   = "start"
	ActionStop                    = "stop"
	ActionRestart                 = "restart"
	ActionDelete                  = "delete"
	ActionUpdatePorts             = "update-ports"
	ActionUpdateNetwork           = "update-network"
	ActionUpdateFirewall          = "update-firewall"
	ActionUpdateProtection        = "update-protection"
	ActionUpdateSSHLogin          = "update-ssh-login"
	ActionUpdateDeleteProtection  = "update-delete-protection"
	ActionUpdateWAF               = "update-waf"
	ActionUpdateWAFErrorPages     = "update-waf-error-pages"
	ActionUpdateS3Mount           = "update-s3-mount"
	ActionUpdateEFS               = "update-efs"
	ActionUpdateResources         = "update-resources"
	ActionUpdateStorageMounts     = "update-storage-mounts"
	ActionCreateVolume            = "create-volume"
	ActionDeleteVolume            = "delete-volume"
	ActionServiceControl          = "service-control"
	ActionInstallService          = "install-service"
	ActionUninstallService        = "uninstall-service"
	ActionConfigureClusterNode    = "configure-cluster-node"
	ActionJoinCluster             = "join-cluster"
	ActionCreateBackup            = "create-backup"
	ActionDeleteBackup            = "delete-backup"
	ActionExportBackup            = "export-backup"
	ActionImportBackup            = "import-backup"
	ActionSetPassword             = "set-password"
	ActionVerifyRootPassword      = "verify-root-password"
	ActionUpdatePasswordAuth      = "update-password-auth"
	ActionUpdateSSHSecure         = "update-ssh-secure"
	ActionRevokeSSHSession        = "revoke-ssh-session"
	ActionConnectXAttach          = "connectx-attach"
	ActionCKSShell                = "cks-shell"
	ActionStateGuardInit          = "stateguard-init"
	ActionStateGuardCapture       = "stateguard-capture"
	ActionStateGuardActivate      = "stateguard-activate"
	ActionStateGuardVerify        = "stateguard-verify"
	ActionStateGuardHeal          = "stateguard-heal"
	ActionStateGuardRequestCommit = "stateguard-request-commit"
	ActionKubernetesJob           = "kubernetes-job"
)

const DefaultSwapMB int64 = 512

// SwapLimitMB returns the compatibility default for VPS specifications created
// before per-instance swap was added.
func SwapLimitMB(spec InstanceSpec) int64 {
	if spec.SwapMB == nil {
		return DefaultSwapMB
	}
	return *spec.SwapMB
}

// Instance states (spec section 11).
const (
	StateProvisioning = "PROVISIONING"
	StateStopped      = "STOPPED"
	StateStarting     = "STARTING"
	StateRunning      = "RUNNING"
	StateStopping     = "STOPPING"
	StateRestarting   = "RESTARTING"
	StateFailed       = "FAILED"
	StateDeleting     = "DELETING"
	StatePending      = "PENDING"
)

type EnrollRequest struct {
	Token          string             `json:"token"`
	CSRPEM         string             `json:"csr_pem"`
	Hostname       string             `json:"hostname"`
	Version        string             `json:"version"`
	InstallationID string             `json:"installation_id"`
	Capacity       scheduler.Capacity `json:"capacity"`
}

type EnrollResponse struct {
	WorkerID        string `json:"worker_id"`
	CertPEM         string `json:"cert_pem"`
	CAPEM           string `json:"ca_pem"`
	S3MasterAddress string `json:"s3_master_address,omitempty"`
	InstallationID  string `json:"installation_id,omitempty"`
}

// ImageRef points at a base image. URL is short-lived (presigned) and never contains long-term credentials.
type ImageRef struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	URL     string `json:"url,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

type InstanceSpec struct {
	Image            ImageRef      `json:"image"`
	RAMMB            int64         `json:"ram_mb"`
	SwapMB           *int64        `json:"swap_mb,omitempty"`
	CPU              float64       `json:"cpu"`
	DiskMB           int64         `json:"disk_mb"`
	Pids             int64         `json:"pids"`
	Hostname         string        `json:"hostname"`
	Init             []string      `json:"init,omitempty"`
	IPAddress        string        `json:"ip_address,omitempty"`
	VPCID            string        `json:"vpc_id,omitempty"`
	SSHPort          int           `json:"ssh_port,omitempty"`
	SSHAuthorizedKey string        `json:"ssh_authorized_key,omitempty"`
	PasswordAuth     bool          `json:"password_auth,omitempty"`
	PortMappings     []PortMapping `json:"port_mappings,omitempty"`
	// PublishSSH/HTTP/HTTPS control managed DNAT (guest 22/80/443). Nil means published.
	PublishSSH     *bool `json:"publish_ssh,omitempty"`
	PublishHTTP    *bool `json:"publish_http,omitempty"`
	PublishHTTPS   *bool `json:"publish_https,omitempty"`
	ProtectionMode *bool `json:"protection_mode,omitempty"`
	// AllowVPCPeers disables bridge port isolation so this VPS can reach other
	// guests on cfbr0 (needed for Redis/cluster east-west traffic).
	AllowVPCPeers   *bool `json:"allow_vpc_peers,omitempty"`
	SSHLoginBlocked *bool `json:"ssh_login_blocked,omitempty"`
	// SSHSecureAccess enables the host SSH gateway + dashboard OTP. Nil means enabled.
	SSHSecureAccess *bool `json:"ssh_secure_access,omitempty"`
	// ConnectXJITMinutes is legacy; prefer ConnectXIdleMinutes.
	ConnectXJITMinutes *int `json:"connectx_jit_minutes,omitempty"`
	// ConnectXIdleMinutes is idle logout window: 5, 15, 30, or 60 (default 15).
	ConnectXIdleMinutes *int `json:"connectx_idle_minutes,omitempty"`
	// ConnectXMaxSessions caps concurrent active ConnectX sessions (1/2/3/5, default 3).
	ConnectXMaxSessions *int `json:"connectx_max_sessions,omitempty"`
	// ConnectXBindSourceIP requires guest connect from the same IP that passed OTP. Nil means off.
	ConnectXBindSourceIP *bool `json:"connectx_bind_source_ip,omitempty"`
	// ConnectXDenyProfile: "strict" (default) or "off".
	ConnectXDenyProfile string `json:"connectx_deny_profile,omitempty"`
	// ConnectXDenyExtra is optional extra deny regex/literal patterns.
	ConnectXDenyExtra []string `json:"connectx_deny_extra,omitempty"`
	// ConnectXRootLogin allows guest login as root via ConnectX. Nil means allowed.
	ConnectXRootLogin *bool `json:"connectx_root_login,omitempty"`
	// ConnectXZT is the full Zero Trust policy bag (session/access/commands/network/auth/files/audit).
	ConnectXZT       *ConnectXZeroTrust `json:"connectx_zt,omitempty"`
	DeleteProtection bool               `json:"delete_protection,omitempty"`
	OWASPProtection  map[string]bool    `json:"owasp_protection,omitempty"`
	// WAFErrorPages maps HTTP status codes (e.g. "403") to custom HTML shown when Nginx returns that status.
	WAFErrorPages  map[string]string `json:"waf_error_pages,omitempty"`
	S3MountPath    string            `json:"s3_mount_path,omitempty"`
	S3ConnectionID string            `json:"s3_connection_id,omitempty"`
	StorageMounts  []StorageMount    `json:"storage_mounts,omitempty"`
	EFSMounts      []StorageMount    `json:"efs_mounts,omitempty"`
	BackupID       string            `json:"backup_id,omitempty"`
	// SecondaryIPs are extra private addresses on eth0 (same /16 bridge).
	SecondaryIPs []string `json:"secondary_ips,omitempty"`
	// UserData runs once inside the guest on the first boot with Protection Mode off.
	UserData string `json:"user_data,omitempty"`
	// Tags and StopProtection are controller metadata; workers ignore them.
	Tags           map[string]string `json:"tags,omitempty"`
	StopProtection bool              `json:"stop_protection,omitempty"`
}

// StorageMount is a per-VPS host-backed persistent directory mounted in the guest.
// It has no size quota; bytes consume the worker's shared storage pool.
type StorageMount struct {
	ID        string `json:"id"`
	GuestPath string `json:"guest_path"`
}

type VolumeFileRequest struct {
	VolumeID  string `json:"volume_id"`
	Action    string `json:"action"` // list|read|write|mkdir|delete|archive|move
	Path      string `json:"path"`   // relative to the volume root; empty only for list/archive root
	Dest      string `json:"dest,omitempty"`
	Content   []byte `json:"content,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// InstanceFileRequest is the same explorer ops against a VPS merged rootfs (guest /).
type InstanceFileRequest struct {
	InstanceID string `json:"instance_id"`
	Action     string `json:"action"` // list|read|write|mkdir|delete|archive|move
	Path       string `json:"path"`
	Dest       string `json:"dest,omitempty"`
	Content    []byte `json:"content,omitempty"`
	Recursive  bool   `json:"recursive,omitempty"`
}

type VolumeFileEntry struct {
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	Kind     string    `json:"kind"` // file|folder|symlink
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified,omitempty"`
}

type VolumeFileResult struct {
	Entries []VolumeFileEntry `json:"entries,omitempty"`
	Content []byte            `json:"content,omitempty"`
}

// S3Mount carries a one-time credential payload over the worker's mTLS channel.
// The worker stores credentials separately from ordinary instance metadata.
type S3Mount struct {
	ConnectionID string `json:"connection_id,omitempty"`
	Endpoint     string `json:"endpoint"`
	Bucket       string `json:"bucket"`
	Region       string `json:"region,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
	AccessKey    string `json:"access_key"`
	SecretKey    string `json:"secret_key"`
	GuestPath    string `json:"guest_path"`
}

type EFSShare struct {
	ID           string `json:"id"`
	GuestPath    string `json:"guest_path,omitempty"`
	Endpoint     string `json:"endpoint"`
	Bucket       string `json:"bucket"`
	Region       string `json:"region,omitempty"`
	Prefix       string `json:"prefix,omitempty"`
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
	Detach       bool   `json:"detach,omitempty"`
}

type PortMapping struct {
	Protocol  string `json:"protocol"`
	GuestPort int    `json:"guest_port"`
	HostPort  int    `json:"host_port"`
}

type FirewallRule struct {
	Action   string `json:"action"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port,omitempty"`
	PortEnd  int    `json:"port_end,omitempty"`
	Source   string `json:"source"`
}

type FirewallSpec struct {
	Scope      string         `json:"scope"`
	InstanceID string         `json:"instance_id,omitempty"`
	GuestIP    string         `json:"guest_ip,omitempty"`
	Restrict   bool           `json:"restrict"`
	Rules      []FirewallRule `json:"rules,omitempty"`
}

type Operation struct {
	DatabaseJobID         string               `json:"database_job_id,omitempty"`
	KubernetesJobID       string               `json:"kubernetes_job_id,omitempty"`
	DockerJobID           string               `json:"docker_job_id,omitempty"`
	Managed               *ManagedSpec         `json:"managed,omitempty"`
	Execution             *Execution           `json:"execution,omitempty"`
	ID                    string               `json:"id"`
	Action                string               `json:"action"`
	InstanceID            string               `json:"instance_id"`
	Spec                  *InstanceSpec        `json:"spec,omitempty"` // create or update operation
	S3Mount               *S3Mount             `json:"s3_mount,omitempty"`
	UnmountS3             bool                 `json:"unmount_s3,omitempty"`
	VolumeID              string               `json:"volume_id,omitempty"`
	VolumeName            string               `json:"volume_name,omitempty"`
	VolumeLimitMB         int64                `json:"volume_limit_mb,omitempty"`
	VolumeFile            *VolumeFileRequest   `json:"volume_file,omitempty"`
	InstanceFile          *InstanceFileRequest `json:"instance_file,omitempty"`
	ServiceName           string               `json:"service_name,omitempty"`
	ServiceAction         string               `json:"service_action,omitempty"`
	ServiceID             string               `json:"service_id,omitempty"`
	BackupID              string               `json:"backup_id,omitempty"`
	BackupArtifact        []byte               `json:"backup_artifact,omitempty"`
	WorkerID              string               `json:"worker_id,omitempty"`
	WAFCategory           string               `json:"waf_category,omitempty"`
	WAFEnabled            bool                 `json:"waf_enabled,omitempty"`
	RootPassword          string               `json:"root_password,omitempty"`
	Username              string               `json:"username,omitempty"` // guest login user (ConnectX / password verify)
	Firewall              *FirewallSpec        `json:"firewall,omitempty"`
	EFS                   *EFSShare            `json:"efs,omitempty"`
	ClusterNode           *ClusterNodeSpec     `json:"cluster_node,omitempty"`
	SSHSessionID          string               `json:"ssh_session_id,omitempty"`
	ConnectXRelayURL      string               `json:"connectx_relay_url,omitempty"`
	ConnectXRelaySID      string               `json:"connectx_relay_session_id,omitempty"`
	ConnectXUsername      string               `json:"connectx_username,omitempty"`
	ConnectXRelaySSH      string               `json:"connectx_relay_ssh,omitempty"` // host:port SSH data plane
	ConnectXHostKey       string               `json:"connectx_host_key,omitempty"`  // relay SSH host key (wire base64)
	StateGuardCommitID    string               `json:"stateguard_commit_id,omitempty"`
	StateGuardRestoreFrom string               `json:"stateguard_restore_from,omitempty"` // inventory source commit for rollback/activate
}

// ClusterNodeSpec configures a FileVPS member of a Cluster Services app (Redis first).
type ClusterNodeSpec struct {
	App         string   `json:"app"`
	ClusterID   string   `json:"cluster_id"`
	NodeID      string   `json:"node_id"`
	Topology    string   `json:"topology"` // master_master | master_slave
	Role        string   `json:"role"`     // primary | replica | member
	DataDir     string   `json:"data_dir"`
	Persistent  bool     `json:"persistent"`
	PrimaryAddr string   `json:"primary_addr,omitempty"`
	MemberAddrs []string `json:"member_addrs,omitempty"`
}

type OpResult struct {
	Execution      *ExecutionResult  `json:"execution,omitempty"`
	OpID           string            `json:"op_id"`
	OK             bool              `json:"ok"`
	Error          string            `json:"error,omitempty"`
	VolumeFile     *VolumeFileResult `json:"volume_file,omitempty"`
	BackupArtifact []byte            `json:"backup_artifact,omitempty"`
	StateGuard     *StateGuardResult `json:"stateguard,omitempty"`
}

// StateGuardResult is returned from stateguard host ops.
type StateGuardResult struct {
	InstanceID string             `json:"instance_id"`
	Action     string             `json:"action"`
	CommitID   string             `json:"commit_id,omitempty"`
	LocalPath  string             `json:"local_path,omitempty"`
	FileCount  int                `json:"file_count,omitempty"`
	DriftCount int                `json:"drift_count,omitempty"`
	Changes    []StateGuardChange `json:"changes,omitempty"`
	CapturedAt time.Time          `json:"captured_at,omitempty"`
	// Message is a guest request-commit note for the dashboard commit box.
	Message string `json:"message,omitempty"`
}

// StateGuardChange is one inventoried path delta.
type StateGuardChange struct {
	Path    string `json:"path"`
	Status  string `json:"status"`
	OldHash string `json:"old_hash,omitempty"`
	NewHash string `json:"new_hash,omitempty"`
}

type InstanceStatus struct {
	ID              string            `json:"id"`
	State           string            `json:"state"`
	Error           string            `json:"error,omitempty"`
	Pid             int               `json:"pid,omitempty"`
	Metrics         InstanceMetrics   `json:"metrics"`
	Services        []ServiceStatus   `json:"services,omitempty"`
	ServiceInstalls map[string]string `json:"service_installs,omitempty"`
}

type ServiceStatus struct {
	Name        string  `json:"name"`
	State       string  `json:"state"` // RUNNING|ENABLED
	CPUPercent  float64 `json:"cpu_percent"`
	MemoryBytes uint64  `json:"memory_bytes"`
	SwapBytes   uint64  `json:"swap_bytes"`
	ListenPorts []int   `json:"listen_ports,omitempty"`
	Logs        string  `json:"logs,omitempty"`
}

type InstanceMetrics struct {
	CPUPercent         float64               `json:"cpu_percent"`
	MemoryCurrentBytes uint64                `json:"memory_current_bytes"`
	MemoryLimitBytes   uint64                `json:"memory_limit_bytes"`
	SwapCurrentBytes   uint64                `json:"swap_current_bytes"`
	SwapLimitBytes     uint64                `json:"swap_limit_bytes"`
	DiskUsageBytes     uint64                `json:"disk_usage_bytes"`
	NetRxBytes         uint64                `json:"net_rx_bytes,omitempty"`
	NetTxBytes         uint64                `json:"net_tx_bytes,omitempty"`
	NetRxBps           uint64                `json:"net_rx_bps,omitempty"`
	NetTxBps           uint64                `json:"net_tx_bps,omitempty"`
	StorageVolumes     []StorageVolumeMetric `json:"storage_volumes,omitempty"`
}

type StorageVolumeMetric struct {
	ID         string `json:"id"`
	UsageBytes uint64 `json:"usage_bytes"`
}

type Heartbeat struct {
	DatabaseResults    []db.Result          `json:"database_results,omitempty"`
	DatabaseStatuses   []db.Status          `json:"database_statuses,omitempty"`
	KubernetesResults  []k8s.Result         `json:"kubernetes_results,omitempty"`
	KubernetesStatuses []k8s.Status         `json:"kubernetes_statuses,omitempty"`
	DockerResults      json.RawMessage      `json:"docker_results,omitempty"`
	DockerStatus       json.RawMessage      `json:"docker_status,omitempty"`
	ManagedApps        []ManagedStatus      `json:"managed_apps,omitempty"`
	ExecutionProgress  []ExecutionProgress  `json:"execution_progress,omitempty"`
	Version            string               `json:"version"`
	InstallationID     string               `json:"installation_id,omitempty"`
	Capacity           scheduler.Capacity   `json:"capacity"`
	Instances          []InstanceStatus     `json:"instances"`
	Volumes            []WorkerVolumeStatus `json:"volumes,omitempty"`
	Backups            []BackupInfo         `json:"backups,omitempty"`
	LogTails           []LogTail            `json:"log_tails,omitempty"`
	Results            []OpResult           `json:"results"`
}

type LogSourceSpec struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	ResourceID string `json:"resource_id"`
	Path       string `json:"path"`
}

type LogTail struct {
	ID    string `json:"id"`
	Text  string `json:"text,omitempty"`
	Error string `json:"error,omitempty"`
	Bytes int    `json:"bytes,omitempty"`
}

// BackupInfo describes a worker-local snapshot. It intentionally excludes SSH keys and mount credentials.
type BackupInfo struct {
	ID         string    `json:"id"`
	InstanceID string    `json:"instance_id"`
	WorkerID   string    `json:"worker_id"`
	Created    time.Time `json:"created"`
	SizeBytes  uint64    `json:"size_bytes"`
	RAMMB      int64     `json:"ram_mb"`
	CPU        float64   `json:"cpu"`
	SwapMB     int64     `json:"swap_mb"`
	DiskMB     int64     `json:"disk_mb"`
	Image      string    `json:"image"`
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
}

type WorkerVolumeStatus struct {
	ID         string `json:"id"`
	UsageBytes uint64 `json:"usage_bytes"`
}

type HeartbeatResponse struct {
	DatabaseAcknowledged   []string    `json:"database_acknowledged,omitempty"`
	KubernetesAcknowledged []string    `json:"kubernetes_acknowledged,omitempty"`
	DockerAcknowledged     []string    `json:"docker_acknowledged,omitempty"`
	Operations             []Operation `json:"operations"`
	S3MasterAddress        string      `json:"s3_master_address,omitempty"`
	DNSHosts               []DNSHost   `json:"dns_hosts,omitempty"`
	// DNSResolver is the controller DNS for guests ("auto" = controller host:53); empty keeps public resolvers.
	DNSResolver string          `json:"dns_resolver,omitempty"`
	LogSources  []LogSourceSpec `json:"log_sources,omitempty"`
	Firewalls   []FirewallSpec  `json:"firewalls,omitempty"`
	EFSShares   []EFSShare      `json:"efs_shares,omitempty"`
	// VRE is optional runtime config pushed when controller VRE gate is enabled.
	VRE json.RawMessage `json:"vre,omitempty"`
}

type DNSHost struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}
