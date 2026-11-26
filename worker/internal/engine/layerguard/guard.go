// Package layerguard authorizes the administrative writable staging layer for
// Secure SSH sessions. Unauthorized guests remain fail-closed (read-only when
// Protection Mode is on). Staging data is preserved on revoke without publishing.
package layerguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Guard tracks per-instance authorized write sessions and remounts the guest root.
type Guard struct {
	StateDir string

	mu        sync.Mutex
	refcount  map[string]map[string]sessionRef // instanceID -> sessionID -> ref
	staging   map[string]string                // sessionID -> staging dir
}

type sessionRef struct {
	PID       int
	CreatedAt time.Time
}

func New(stateDir string) *Guard {
	return &Guard{
		StateDir: stateDir,
		refcount: map[string]map[string]sessionRef{},
		staging:  map[string]string{},
	}
}

func (g *Guard) stagingRoot(instanceID, sessionID string) string {
	return filepath.Join(g.StateDir, "instances", instanceID, "ssh-sessions", sessionID, "staging")
}

// AuthorizeWriteLayer grants write access for a verified SSH session.
// When this is the first active session, the guest root is remounted read-write.
func (g *Guard) AuthorizeWriteLayer(instanceID, sessionID string, guestPID int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if instanceID == "" || sessionID == "" {
		return fmt.Errorf("instance and session required")
	}
	dir := g.stagingRoot(instanceID, sessionID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if g.refcount[instanceID] == nil {
		g.refcount[instanceID] = map[string]sessionRef{}
	}
	first := len(g.refcount[instanceID]) == 0
	g.refcount[instanceID][sessionID] = sessionRef{PID: guestPID, CreatedAt: time.Now().UTC()}
	g.staging[sessionID] = dir
	if first && guestPID > 0 {
		if err := remountGuest(guestPID, false); err != nil {
			delete(g.refcount[instanceID], sessionID)
			if len(g.refcount[instanceID]) == 0 {
				delete(g.refcount, instanceID)
			}
			delete(g.staging, sessionID)
			return fmt.Errorf("authorize write layer: %w", err)
		}
	}
	return nil
}

// Revoke removes write authorization for a session. When no sessions remain,
// the guest root is remounted read-only. Staging is preserved (not deleted).
func (g *Guard) Revoke(instanceID, sessionID string, guestPID int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	sessions := g.refcount[instanceID]
	if sessions == nil {
		return nil
	}
	delete(sessions, sessionID)
	// Preserve staging directory contents for forensic / policy recovery.
	if len(sessions) == 0 {
		delete(g.refcount, instanceID)
		if guestPID > 0 {
			_ = remountGuest(guestPID, true)
		}
	}
	return nil
}

// Status reports write-layer authorization for an instance.
func (g *Guard) Status(instanceID string) (authorized bool, sessions int, stagingDirs []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	sessionsMap := g.refcount[instanceID]
	if sessionsMap == nil {
		return false, 0, nil
	}
	dirs := make([]string, 0, len(sessionsMap))
	for sid := range sessionsMap {
		if d := g.staging[sid]; d != "" {
			dirs = append(dirs, d)
		}
	}
	return len(sessionsMap) > 0, len(sessionsMap), dirs
}

// ActiveSessionIDs returns authorized session IDs for an instance.
func (g *Guard) ActiveSessionIDs(instanceID string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0)
	for sid := range g.refcount[instanceID] {
		out = append(out, sid)
	}
	return out
}

func remountGuest(pid int, readOnly bool) error {
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	// Remount guest '/' inside the instance mount namespace.
	cmd := exec.Command("nsenter", "-t", strconv.Itoa(pid), "-m", "mount", "-o", "remount,"+mode, "/")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nsenter remount %s: %s: %w", mode, out, err)
	}
	return nil
}
