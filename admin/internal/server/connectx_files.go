package server

import (
	"fmt"
	"path"
	"strings"

	"github.com/clofix/filevps/worker/pkg/proto"
)

// connectXFileOp is a high-level file-plane action enforced by Zero Trust Files policy.
type connectXFileOp string

const (
	cxFileList   connectXFileOp = "list"
	cxFileRead   connectXFileOp = "read"
	cxFileWrite  connectXFileOp = "write"
	cxFileDelete connectXFileOp = "delete"
	cxFileMkdir  connectXFileOp = "mkdir"
	cxFileMove   connectXFileOp = "move"
)

func connectXMaxFileBytes(spec proto.InstanceSpec) int64 {
	mb := connectXZT(spec).Files.MaxFileMB
	if mb <= 0 {
		mb = 50
	}
	return int64(mb) * 1024 * 1024
}

func pathRestricted(spec proto.InstanceSpec, rel string) bool {
	zt := connectXZT(spec)
	rel = "/" + strings.Trim(rel, "/")
	lower := strings.ToLower(rel)
	check := func(p string) bool {
		p = strings.TrimSpace(p)
		if p == "" {
			return false
		}
		p = "/" + strings.Trim(strings.ToLower(p), "/")
		return lower == p || strings.HasPrefix(lower, p+"/") || strings.Contains(lower, p)
	}
	for _, p := range zt.Files.RestrictedPaths {
		if check(p) {
			return true
		}
	}
	if zt.Files.SensitiveMode == "block" || zt.Files.SensitiveMode == "" {
		for _, p := range []string{"/etc/shadow", "/etc/gshadow", "/root/.ssh", "id_rsa", "id_ed25519", ".pem"} {
			if check(p) || strings.Contains(lower, strings.ToLower(p)) {
				return true
			}
		}
	}
	return false
}

func executableUploadBlocked(spec proto.InstanceSpec, rel string) bool {
	if connectXZT(spec).Files.ExecutableUpload {
		return false
	}
	ext := strings.ToLower(path.Ext(rel))
	switch ext {
	case ".sh", ".bash", ".zsh", ".exe", ".bin", ".run", ".out", ".py", ".pl", ".rb", ".js", ".msi", ".bat", ".cmd", ".ps1":
		return true
	}
	return strings.ToLower(path.Base(rel)) == "a.out"
}

// connectXFilesPolicyActive is true after an operator has saved the Zero Trust bag.
func connectXFilesPolicyActive(spec proto.InstanceSpec) bool {
	return spec.ConnectXZT != nil
}

// connectXFileAllowed enforces Files Zero Trust on the instance file explorer / file plane.
// Max file size is always enforced. Upload/download/path ACLs apply once ConnectXZT is saved.
func connectXFileAllowed(spec proto.InstanceSpec, op connectXFileOp, rel string, size int) error {
	zt := connectXZT(spec)
	rel = strings.Trim(rel, "/")
	if op == cxFileWrite {
		max := connectXMaxFileBytes(spec)
		if int64(size) > max {
			return fmt.Errorf("file exceeds maximum size (%d MB)", zt.Files.MaxFileMB)
		}
	}
	if !connectXFilesPolicyActive(spec) {
		return nil
	}
	switch op {
	case cxFileRead:
		if !zt.Files.DownloadAllow {
			return fmt.Errorf("file download is denied by Zero Trust policy")
		}
	case cxFileWrite, cxFileMkdir:
		if !zt.Files.UploadAllow {
			return fmt.Errorf("file upload is denied by Zero Trust policy")
		}
		if op == cxFileWrite && executableUploadBlocked(spec, rel) {
			return fmt.Errorf("executable upload is denied by Zero Trust policy")
		}
	case cxFileMove:
		if !zt.Files.OverwriteAllow {
			return fmt.Errorf("file overwrite/move is denied by Zero Trust policy")
		}
	case cxFileDelete, cxFileList:
		// list always allowed when policy active; delete allowed unless path restricted
	}
	if rel != "" && pathRestricted(spec, rel) {
		return fmt.Errorf("path is restricted by Zero Trust policy")
	}
	return nil
}
