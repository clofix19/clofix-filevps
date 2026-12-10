package server

import "sync"

// connectXMaxGuestLogins caps wrong guest username/password attempts per OTP
// session. The client may re-prompt, so without a cap one OTP would allow
// unlimited password guessing against the guest.
const connectXMaxGuestLogins = 5

type connectXLoginFails struct {
	mu     sync.Mutex
	bySess map[string]int
}

// fail records a wrong login and returns attempts left (0 = session must close).
func (f *connectXLoginFails) fail(sessionID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.bySess == nil {
		f.bySess = map[string]int{}
	}
	f.bySess[sessionID]++
	left := connectXMaxGuestLogins - f.bySess[sessionID]
	if left <= 0 {
		delete(f.bySess, sessionID)
		return 0
	}
	return left
}

func (f *connectXLoginFails) clear(sessionID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.bySess, sessionID)
}
