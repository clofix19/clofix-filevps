package proto

// ConnectXZeroTrust is the Zero Trust policy bag for ConnectX (persisted on InstanceSpec).
type ConnectXZeroTrust struct {
	Session  ConnectXZTSession  `json:"session"`
	Access   ConnectXZTAccess   `json:"access"`
	Commands ConnectXZTCommands `json:"commands"`
	Network  ConnectXZTNetwork  `json:"network"`
	Auth     ConnectXZTAuth     `json:"auth"`
	Files    ConnectXZTFiles    `json:"files"`
	Audit    ConnectXZTAudit    `json:"audit"`
}

type ConnectXZTSession struct {
	IdleMinutes        int  `json:"idle_minutes"`         // 5/10/15/30
	MaxSessions        int  `json:"max_sessions"`         // 1/2/3/5
	MaxDurationMinutes int  `json:"max_duration_minutes"` // 15/30/60/120; 0 with AutoExpiry=false
	AutoExpiry         bool `json:"auto_expiry"`
	ReauthMinutes      int  `json:"reauth_minutes"` // 0=off, 15/30/60
	SingleDevice       bool `json:"single_device"`
	SessionResume      bool `json:"session_resume"` // false = deny resume
	ForceDisconnect    bool `json:"force_disconnect"` // admin kill enabled (always true product-wise)
}

type ConnectXZTAccess struct {
	RootLogin       bool     `json:"root_login"`
	BindSourceIP    bool     `json:"bind_source_ip"`
	AllowedCIDRs    []string `json:"allowed_cidrs"`
	GuestUsers      []string `json:"guest_users"` // empty = all permitted
	JITMinutes      int      `json:"jit_minutes"` // 15/30/60
	OTPMode         string   `json:"otp_mode"`    // always|conditional
	AdminApproval   string   `json:"admin_approval"` // always|risk
	Schedule        string   `json:"schedule"`    // free text / cron-like; planned
	GeoMode         string   `json:"geo_mode"`    // off|allow|block
	GeoCountries    []string `json:"geo_countries"`
	NewDeviceReauth bool     `json:"new_device_reauth"`
}

type ConnectXZTCommands struct {
	Profile            string   `json:"profile"` // custom|strict|off
	DenyExtra          []string `json:"deny_extra"`
	BuiltinsEnabled    bool     `json:"builtins_enabled"`
	StrictMode         bool     `json:"strict_mode"`
	ShellAccess        bool     `json:"shell_access"`
	PrivilegeEscalation bool    `json:"privilege_escalation"`
	PackageInstall     bool     `json:"package_install"`
	ServiceMgmt        bool     `json:"service_mgmt"`
	FirewallMod        bool     `json:"firewall_mod"`
	UserMgmt           bool     `json:"user_mgmt"`
	SystemReboot       bool     `json:"system_reboot"`
}

type ConnectXZTNetwork struct {
	AllowedSources     []string `json:"allowed_sources"`
	RateLimitPerMin    int      `json:"rate_limit_per_min"`
	ConnectTimeoutSec  int      `json:"connect_timeout_sec"`
	ConcurrentLimit    int      `json:"concurrent_limit"`
	RelayOnly          bool     `json:"relay_only"`
	DirectGuestSSH     string   `json:"direct_guest_ssh"` // disabled|restricted
	SuspiciousAction   string   `json:"suspicious_action"` // block|alert
	NetworkIsolation   bool     `json:"network_isolation"`
}

type ConnectXZTAuth struct {
	OTPExpiryMinutes     int  `json:"otp_expiry_minutes"` // 2/5/10
	OTPAttempts          int  `json:"otp_attempts"`       // 3/5
	OTPReuseNever        bool `json:"otp_reuse_never"`
	PairingExpiryMinutes int  `json:"pairing_expiry_minutes"` // 5/15/30/60
	PairingOneTime       bool `json:"pairing_one_time"`
	FailLockoutAttempts  int  `json:"fail_lockout_attempts"` // 5/10
	LockoutMinutes       int  `json:"lockout_minutes"`       // 5/15/30
	CredentialReverify   bool `json:"credential_reverify"`
	DeviceVerification   string `json:"device_verification"` // required|optional
}

type ConnectXZTFiles struct {
	UploadAllow      bool     `json:"upload_allow"`
	DownloadAllow    bool     `json:"download_allow"`
	MaxFileMB        int      `json:"max_file_mb"`
	RestrictedPaths  []string `json:"restricted_paths"`
	SensitiveMode    string   `json:"sensitive_mode"` // block|approval
	ExecutableUpload bool     `json:"executable_upload"`
	OverwriteAllow   bool     `json:"overwrite_allow"`
	AuditOps         bool     `json:"audit_ops"`
}

type ConnectXZTAudit struct {
	LoginAudit       bool `json:"login_audit"`
	SessionAudit     bool `json:"session_audit"`
	ApprovalHistory  bool `json:"approval_history"`
	CommandAudit     bool `json:"command_audit"`
	FileAudit        bool `json:"file_audit"`
	PolicyHistory    bool `json:"policy_history"`
	AdminActivity    bool `json:"admin_activity"`
	TamperEvident    bool `json:"tamper_evident"`
	RetentionDays    int  `json:"retention_days"` // 30/90/180/365
}

// DefaultConnectXZeroTrust returns product defaults.
func DefaultConnectXZeroTrust() ConnectXZeroTrust {
	return ConnectXZeroTrust{
		Session: ConnectXZTSession{
			IdleMinutes: 15, MaxSessions: 3, MaxDurationMinutes: 60,
			AutoExpiry: true, ReauthMinutes: 0, SingleDevice: false,
			SessionResume: false, ForceDisconnect: true,
		},
		Access: ConnectXZTAccess{
			RootLogin: true, BindSourceIP: false, AllowedCIDRs: nil, GuestUsers: nil,
			JITMinutes: 30, OTPMode: "always", AdminApproval: "always",
			Schedule: "", GeoMode: "off", NewDeviceReauth: false,
		},
		Commands: ConnectXZTCommands{
			Profile: "custom", DenyExtra: nil, BuiltinsEnabled: true, StrictMode: false,
			ShellAccess: true, PrivilegeEscalation: true, PackageInstall: true,
			ServiceMgmt: true, FirewallMod: true, UserMgmt: true, SystemReboot: true,
		},
		Network: ConnectXZTNetwork{
			RateLimitPerMin: 30, ConnectTimeoutSec: 60, ConcurrentLimit: 3,
			RelayOnly: true, DirectGuestSSH: "disabled", SuspiciousAction: "block",
			NetworkIsolation: true,
		},
		Auth: ConnectXZTAuth{
			OTPExpiryMinutes: 5, OTPAttempts: 5, OTPReuseNever: true,
			PairingExpiryMinutes: 5, PairingOneTime: true,
			FailLockoutAttempts: 5, LockoutMinutes: 15,
			CredentialReverify: true, DeviceVerification: "optional",
		},
		Files: ConnectXZTFiles{
			UploadAllow: false, DownloadAllow: false, MaxFileMB: 50,
			SensitiveMode: "block", ExecutableUpload: false, OverwriteAllow: false, AuditOps: true,
		},
		Audit: ConnectXZTAudit{
			LoginAudit: true, SessionAudit: true, ApprovalHistory: true,
			CommandAudit: false, FileAudit: true, PolicyHistory: true,
			AdminActivity: true, TamperEvident: true, RetentionDays: 30,
		},
	}
}
