package lifecycle

import (
	"errors"
	"fmt"

	"github.com/clofix/filevps/worker/internal/sshgateway"
)

// SSHGateway is set by the agent after mTLS client construction.
var globalSSHGateway *sshgateway.Manager

// SetSSHGateway registers the host SSH OTP gateway used by Secure SSH Access.
func SetSSHGateway(m *sshgateway.Manager) { globalSSHGateway = m }

// SSHInstanceInfo returns gateway lookup metadata for a running instance.
func (e *Engine) SSHInstanceInfo(id string) (sshgateway.InstanceInfo, bool) {
	m, err := e.get(id)
	if err != nil {
		return sshgateway.InstanceInfo{}, false
	}
	return sshgateway.InstanceInfo{
		ID: id, Spec: m.Spec, GuestPID: m.Pid,
	}, true
}

func (e *Engine) ensureSSHGateway(m *Meta) {
	if globalSSHGateway == nil || m == nil {
		return
	}
	info := sshgateway.InstanceInfo{ID: m.ID, Spec: m.Spec, GuestPID: m.Pid}
	if err := globalSSHGateway.Ensure(info); err != nil {
		m.Error = fmt.Sprintf("ssh gateway: %v", err)
	}
}

func (e *Engine) stopSSHGateway(id string) {
	if globalSSHGateway != nil {
		globalSSHGateway.Stop(id)
	}
}

// UpdateSSHSecure toggles the host OTP gateway and republishes network rules.
func (e *Engine) UpdateSSHSecure(id string, enabled bool) error {
	m, err := e.get(id)
	if err != nil {
		return err
	}
	previous := m.Spec.SSHSecureAccess
	m.Spec.SSHSecureAccess = &enabled
	if err := e.configureSSHFiles(id, m.Spec, e.guestOwner(m)); err != nil {
		m.Spec.SSHSecureAccess = previous
		return err
	}
	if err := e.save(m); err != nil {
		m.Spec.SSHSecureAccess = previous
		return err
	}
	e.reloadGuestSSHD(id, m)
	if m.Pid > 0 && m.Spec.IPAddress != "" {
		if err := e.Network.SyncPorts(id, m.Spec.IPAddress, m.Spec.SSHPort, m.Spec); err != nil {
			return err
		}
	}
	if enabled {
		e.ensureSSHGateway(m)
	} else {
		e.stopSSHGateway(id)
	}
	return nil
}

// RevokeSSHSession removes LayerGuard write access for an authorized session.
func (e *Engine) RevokeSSHSession(instanceID, sessionID string) error {
	if sessionID == "" {
		return errors.New("session id required")
	}
	if globalSSHGateway == nil {
		return nil
	}
	globalSSHGateway.RevokeSession(instanceID, sessionID)
	return nil
}
