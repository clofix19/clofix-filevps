package connectx

import (
	"strings"
	"sync"
	"time"
)

// KnownDevice is a ConnectX client_id previously approved for an instance.
type KnownDevice struct {
	InstanceID string    `json:"instance_id"`
	ClientID   string    `json:"client_id"`
	SourceIP   string    `json:"source_ip,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

type deviceStore struct {
	mu   sync.Mutex
	byKey map[string]*KnownDevice // instanceID + "\x00" + clientID
}

func (s *Service) devices() *deviceStore {
	if s.devs == nil {
		s.devs = &deviceStore{byKey: map[string]*KnownDevice{}}
	}
	return s.devs
}

func deviceKey(instanceID, clientID string) string {
	return strings.TrimSpace(instanceID) + "\x00" + strings.ToLower(strings.TrimSpace(clientID))
}

// RememberDevice records a successful ConnectX login device.
func (s *Service) RememberDevice(instanceID, clientID, sourceIP string) {
	instanceID = strings.TrimSpace(instanceID)
	clientID = strings.TrimSpace(clientID)
	if instanceID == "" || clientID == "" {
		return
	}
	st := s.devices()
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	k := deviceKey(instanceID, clientID)
	if d := st.byKey[k]; d != nil {
		d.LastSeen = now
		if sourceIP != "" {
			d.SourceIP = sourceIP
		}
		return
	}
	st.byKey[k] = &KnownDevice{
		InstanceID: instanceID, ClientID: clientID, SourceIP: sourceIP,
		FirstSeen: now, LastSeen: now,
	}
}

// DeviceKnown reports whether client_id has completed a prior approved login.
func (s *Service) DeviceKnown(instanceID, clientID string) bool {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return false
	}
	st := s.devices()
	st.mu.Lock()
	defer st.mu.Unlock()
	_, ok := st.byKey[deviceKey(instanceID, clientID)]
	return ok
}

// AllowDevice pre-approves a client_id (admin action / OTP approval path).
func (s *Service) AllowDevice(instanceID, clientID string) {
	s.RememberDevice(instanceID, clientID, "")
}
