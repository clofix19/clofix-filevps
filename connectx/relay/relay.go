// Package relay provides a muxed byte-forward tunnel with optional command deny-list.
package relay

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/clofix/connectx/policy"
)

var ErrSessionNotFound = errors.New("relay session not found")

// Session is a named bidirectional pipe between client and agent.
type Session struct {
	ID        string
	CreatedAt time.Time
	ExpiresAt time.Time // effective deadline (idle and/or hard)
	Done      <-chan struct{}

	client net.Conn
	agent  net.Conn
	mu     sync.Mutex
	closed bool
	doneCh chan struct{}
	deny   *policy.Engine

	idleTTL         time.Duration // if >0, traffic extends ExpiresAt
	hardExpires     time.Time     // optional absolute max (zero = none)
	connectDeadline time.Time     // close if both sides not attached by this time
	audit           *auditSink
}

// BindConfig is the Zero Trust payload applied after guest authorize.
type BindConfig struct {
	HardExpires    time.Time
	IdleTTL        time.Duration
	ConnectTimeout time.Duration
	Profile        string
	Extra          []string
	CommandAudit   bool
	AuditURL       string
	AuditToken     string
	InstanceID     string
	SessionID      string
}

// Hub tracks live relay sessions.
type Hub struct {
	mu   sync.Mutex
	sess map[string]*Session
}

func NewHub() *Hub {
	h := &Hub{sess: map[string]*Session{}}
	go h.expiryLoop()
	return h
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "cxs-" + hex.EncodeToString(b[:])
}

// Open creates an empty session waiting for client and agent.
func (h *Hub) Open() *Session {
	ch := make(chan struct{})
	s := &Session{
		ID: newID(), CreatedAt: time.Now().UTC(), doneCh: ch, Done: ch,
		deny: policy.New(policy.ProfileOff, nil), // no rules until admin bind supplies Custom Command Rules
	}
	h.mu.Lock()
	h.sess[s.ID] = s
	h.mu.Unlock()
	return s
}

func (h *Hub) Get(id string) (*Session, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sess[id]
	if !ok {
		return nil, ErrSessionNotFound
	}
	return s, nil
}

// BindPolicy sets deny-list, optional hard expiry, idle TTL, connect timeout, and command audit.
func (h *Hub) BindPolicy(id string, cfg BindConfig) error {
	s, err := h.Get(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSessionNotFound
	}
	profile := cfg.Profile
	if profile == "" {
		profile = policy.ProfileCustom
	}
	s.deny = policy.New(profile, cfg.Extra)
	s.hardExpires = cfg.HardExpires
	s.idleTTL = cfg.IdleTTL
	if cfg.CommandAudit {
		s.audit = newAuditSink(cfg.AuditURL, cfg.AuditToken, cfg.InstanceID, cfg.SessionID, id)
	} else {
		s.audit = nil
	}
	now := time.Now().UTC()
	if cfg.ConnectTimeout > 0 && (s.client == nil || s.agent == nil) {
		s.connectDeadline = now.Add(cfg.ConnectTimeout)
	} else {
		s.connectDeadline = time.Time{}
	}
	if cfg.IdleTTL > 0 {
		s.ExpiresAt = now.Add(cfg.IdleTTL)
		if !cfg.HardExpires.IsZero() && cfg.HardExpires.Before(s.ExpiresAt) {
			s.ExpiresAt = cfg.HardExpires
		}
	} else {
		s.ExpiresAt = cfg.HardExpires
	}
	return nil
}

func (s *Session) touchIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.idleTTL <= 0 {
		return
	}
	next := time.Now().UTC().Add(s.idleTTL)
	if !s.hardExpires.IsZero() && next.After(s.hardExpires) {
		next = s.hardExpires
	}
	s.ExpiresAt = next
}

var ErrAlreadyAttached = errors.New("relay side already attached")

// AttachClient binds the client side and starts pumping when both ends present.
func (h *Hub) AttachClient(id string, c net.Conn) error {
	s, err := h.Get(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSessionNotFound
	}
	if s.client != nil {
		return ErrAlreadyAttached
	}
	s.client = c
	if s.client != nil && s.agent != nil {
		s.connectDeadline = time.Time{}
	}
	s.maybePumpLocked()
	return nil
}

// AttachAgent binds the agent side.
func (h *Hub) AttachAgent(id string, c net.Conn) error {
	s, err := h.Get(id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSessionNotFound
	}
	if s.agent != nil {
		return ErrAlreadyAttached
	}
	s.agent = c
	if s.client != nil && s.agent != nil {
		s.connectDeadline = time.Time{}
	}
	s.maybePumpLocked()
	return nil
}

func (s *Session) maybePumpLocked() {
	if s.client == nil || s.agent == nil || s.closed {
		return
	}
	client, agent := s.client, s.agent
	deny := s.deny
	audit := s.audit
	needFilter := (deny != nil && deny.Enabled()) || audit != nil
	go func() {
		var once sync.Once
		closeBoth := func() {
			once.Do(func() {
				_ = client.Close()
				_ = agent.Close()
			})
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer closeBoth()
			_, _ = io.Copy(client, agent)
		}()
		go func() {
			defer wg.Done()
			defer closeBoth()
			onActivity := func() { s.touchIdle() }
			onCommand := func(cmd string, denied bool) {
				if audit != nil {
					audit.post(cmd, denied)
				}
			}
			if needFilter {
				_, _ = filterCopy(agent, client, deny, client, onActivity, onCommand)
			} else {
				_, _ = copyWithTouch(agent, client, onActivity)
			}
		}()
		wg.Wait()
		s.mu.Lock()
		if !s.closed {
			s.closed = true
			close(s.doneCh)
		}
		s.mu.Unlock()
	}()
}

// filterCopy forwards keystrokes immediately (so Tab completion works) but
// withholds Enter: denied commands are cleared with Ctrl-U and never submitted.
func copyWithTouch(dst io.Writer, src io.Reader, onActivity func()) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if onActivity != nil {
				onActivity()
			}
			nw, werr := dst.Write(buf[:n])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return written, nil
			}
			return written, err
		}
	}
}

func filterCopy(dst io.Writer, src io.Reader, eng *policy.Engine, echoTo io.Writer, onActivity func(), onCommand func(cmd string, denied bool)) (int64, error) {
	buf := make([]byte, 4096)
	var line []byte
	var written int64
	usedTab := false
	writeDst := func(b []byte) error {
		if onActivity != nil {
			onActivity()
		}
		nw, err := dst.Write(b)
		written += int64(nw)
		return err
	}
	notify := func(msg string) {
		if echoTo != nil {
			_, _ = io.WriteString(echoTo, msg)
		}
	}
	handleEnter := func() error {
		cmd := string(line)
		reason := ""
		if eng != nil && eng.Enabled() {
			reason = eng.DenyReason(cmd)
			if reason == "" && usedTab {
				reason = eng.DenyReasonAfterCompletion(cmd)
			}
		}
		deny := reason != ""
		line = line[:0]
		usedTab = false
		if onCommand != nil {
			onCommand(cmd, deny)
		}
		if deny {
			// Clear the guest line editor (includes Tab-completed text) and do not send Enter.
			if err := writeDst([]byte{0x15}); err != nil { // Ctrl-U
				return err
			}
			if reason != "" && reason != "pattern" {
				notify("\r\n[connectx] command blocked by policy (" + reason + ")\r\n")
			} else {
				notify("\r\n[connectx] command blocked by policy\r\n")
			}
			return nil
		}
		return writeDst([]byte{'\r'})
	}
	for {
		n, err := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			for len(chunk) > 0 {
				b := chunk[0]
				chunk = chunk[1:]
				switch b {
				case '\r', '\n':
					if b == '\r' && len(chunk) > 0 && chunk[0] == '\n' {
						chunk = chunk[1:]
					}
					if err := handleEnter(); err != nil {
						return written, err
					}
				case '\t':
					usedTab = true
					if err := writeDst([]byte{'\t'}); err != nil {
						return written, err
					}
				case 0x7f, 0x08:
					if len(line) > 0 {
						line = line[:len(line)-1]
					}
					if err := writeDst([]byte{b}); err != nil {
						return written, err
					}
				case 0x03: // Ctrl-C
					line = line[:0]
					usedTab = false
					if err := writeDst([]byte{0x03}); err != nil {
						return written, err
					}
				case 0x15: // Ctrl-U
					line = line[:0]
					usedTab = false
					if err := writeDst([]byte{0x15}); err != nil {
						return written, err
					}
				default:
					if b >= 0x20 || b == 0x1b {
						// Printable or ESC (arrows often start with ESC) — track printables only.
						if b >= 0x20 {
							line = append(line, b)
						} else {
							// ESC sequences: forward; line tracking becomes best-effort.
							usedTab = true
						}
					}
					if err := writeDst([]byte{b}); err != nil {
						return written, err
					}
					if len(line) > 8192 {
						line = line[:0]
						usedTab = true
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return written, nil
			}
			return written, err
		}
	}
}

// Close removes and closes a session.
func (h *Hub) Close(id string) {
	h.mu.Lock()
	s, ok := h.sess[id]
	if ok {
		delete(h.sess, id)
	}
	h.mu.Unlock()
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.client != nil {
		_ = s.client.Close()
	}
	if s.agent != nil {
		_ = s.agent.Close()
	}
	close(s.doneCh)
}

func (h *Hub) expiryLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now().UTC()
		h.mu.Lock()
		var expired []string
		for id, s := range h.sess {
			s.mu.Lock()
			exp := s.ExpiresAt
			connDead := s.connectDeadline
			both := s.client != nil && s.agent != nil
			closed := s.closed
			s.mu.Unlock()
			if closed {
				continue
			}
			if !connDead.IsZero() && !both && !connDead.After(now) {
				expired = append(expired, id)
				continue
			}
			if !exp.IsZero() && !exp.After(now) {
				expired = append(expired, id)
			}
		}
		h.mu.Unlock()
		for _, id := range expired {
			h.Close(id)
		}
	}
}
