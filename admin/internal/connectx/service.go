package connectx

import (
	"sync"
	"time"

	"github.com/clofix/connectx/pairing"
	"github.com/clofix/filevps/admin/internal/sshsecure"
)

// PairPolicy is per-instance ConnectX auth/network policy used at pair submit.
type PairPolicy struct {
	RatePerMin    int
	FailThreshold int
	LockMinutes   int
	OTPAttempts   int
	ChallengeTTL  time.Duration
}

// DefaultPairPolicy matches historical ConnectX defaults.
func DefaultPairPolicy() PairPolicy {
	return PairPolicy{
		RatePerMin: 30, FailThreshold: 3, LockMinutes: 15,
		OTPAttempts: 5, ChallengeTTL: pairing.PairTTL,
	}
}

// Service issues and validates ConnectX pairing keys, binding into sshsecure challenges.
type Service struct {
	Repo   Repository
	SSH    *sshsecure.Service
	// ResolvePolicy returns Zero Trust pair/auth settings for an instance (optional).
	ResolvePolicy func(instanceID string) PairPolicy
	rateMu        sync.Mutex
	hits          map[string][]time.Time
	lock          *lockoutState
	login         *loginStore
	devs          *deviceStore
}

func NewService(repo Repository, ssh *sshsecure.Service) *Service {
	if repo == nil {
		repo = NewMemory()
	}
	return &Service{
		Repo: repo, SSH: ssh, hits: map[string][]time.Time{},
		lock: &lockoutState{byIP: map[string]*IPBlock{}},
		login: &loginStore{byID: map[string]*sessionLogin{}},
		devs:  &deviceStore{byKey: map[string]*KnownDevice{}},
	}
}

func (s *Service) pairPolicy(instanceID string) PairPolicy {
	pol := DefaultPairPolicy()
	if s != nil && s.ResolvePolicy != nil && instanceID != "" {
		pol = s.ResolvePolicy(instanceID)
	}
	if pol.RatePerMin <= 0 {
		pol.RatePerMin = 30
	}
	if pol.FailThreshold <= 0 {
		pol.FailThreshold = 3
	}
	if pol.LockMinutes <= 0 {
		pol.LockMinutes = 15
	}
	if pol.OTPAttempts <= 0 {
		pol.OTPAttempts = 5
	}
	if pol.ChallengeTTL <= 0 {
		pol.ChallengeTTL = pairing.PairTTL
	}
	return pol
}

func (s *Service) rateLimited(bucket string, limit int, window time.Duration) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	cut := now.Add(-window)
	keep := s.hits[bucket][:0]
	for _, t := range s.hits[bucket] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if keep == nil {
		keep = []time.Time{}
	}
	s.hits[bucket] = keep
	return len(keep) >= limit
}

func (s *Service) noteHit(bucket string) {
	s.rateMu.Lock()
	s.hits[bucket] = append(s.hits[bucket], time.Now())
	s.rateMu.Unlock()
}

// IssuePairing creates a new CF-… key for the instance (admin may Show/Copy while unused).
func (s *Service) IssuePairing(accountID, instanceID string) (pairing.Record, error) {
	return s.IssuePairingTTL(accountID, instanceID, pairing.PairTTL)
}

// IssuePairingTTL creates a pairing key with a custom unused-window TTL.
func (s *Service) IssuePairingTTL(accountID, instanceID string, ttl time.Duration) (pairing.Record, error) {
	_, _ = s.Repo.ExpireStale(time.Now().UTC())
	bucket := "cxissue:" + instanceID
	if s.rateLimited(bucket, 20, time.Hour) {
		return pairing.Record{}, sshsecure.ErrRateLimited
	}
	s.noteHit(bucket)
	rec, err := pairing.Generate(Pepper(), instanceID, accountID, AdminRoute())
	if err != nil {
		return pairing.Record{}, err
	}
	if ttl <= 0 {
		ttl = pairing.PairTTL
	}
	rec.ExpiresAt = time.Now().UTC().Add(ttl)
	// Keep plaintext on Admin only while unused (Show/Copy). Agent never receives it.
	if err := s.Repo.Save(rec); err != nil {
		return pairing.Record{}, err
	}
	return rec, nil
}

// ListPairing returns active pairing keys (expired auto-deleted).
func (s *Service) ListPairing(instanceID string) ([]pairing.Record, error) {
	_, _ = s.Repo.ExpireStale(time.Now().UTC())
	return s.Repo.ListByInstance(instanceID, 100)
}

// RevealPairing returns the full CF-… key for admin Show while not expired.
func (s *Service) RevealPairing(instanceID, pairingID string) (pairing.Record, error) {
	_, _ = s.Repo.ExpireStale(time.Now().UTC())
	rec, err := s.Repo.Get(pairingID)
	if err != nil {
		return pairing.Record{}, err
	}
	if rec.InstanceID != instanceID {
		return pairing.Record{}, pairing.ErrNotFound
	}
	if rec.Status == "expired" || time.Now().UTC().After(rec.ExpiresAt) {
		return pairing.Record{}, pairing.ErrExpired
	}
	if rec.Status == "used" || rec.Status == "pending" || rec.KeyDisplay == "" {
		return pairing.Record{}, pairing.ErrUsed
	}
	return rec, nil
}

// DeletePairing removes a pairing key for the instance.
func (s *Service) DeletePairing(instanceID, pairingID string) error {
	rec, err := s.Repo.Get(pairingID)
	if err != nil {
		return err
	}
	if rec.InstanceID != instanceID {
		return pairing.ErrNotFound
	}
	return s.Repo.Delete(pairingID)
}

// SubmitPairing validates a client-submitted CF-… key and creates a ConnectX pending challenge.
func (s *Service) SubmitPairing(key, sourceIP, clientID string) (pairing.Record, sshsecure.Challenge, error) {
	if _, err := s.CheckIPBlocked(sourceIP); err != nil {
		return pairing.Record{}, sshsecure.Challenge{}, err
	}
	_, _ = s.Repo.ExpireStale(time.Now().UTC())
	token, _, err := pairing.Parse(key)
	if err != nil {
		s.NotePairFailPolicy(sourceIP, "", DefaultPairPolicy().FailThreshold, DefaultPairPolicy().LockMinutes)
		return pairing.Record{}, sshsecure.Challenge{}, err
	}
	hash := pairing.HashToken(Pepper(), token)
	rec, err := s.Repo.GetByTokenHash(hash)
	if err != nil {
		s.NotePairFailPolicy(sourceIP, "", DefaultPairPolicy().FailThreshold, DefaultPairPolicy().LockMinutes)
		return pairing.Record{}, sshsecure.Challenge{}, pairing.ErrNotFound
	}
	pol := s.pairPolicy(rec.InstanceID)
	now := time.Now().UTC()
	rec.RefreshStatus(now)
	if rec.Status == "expired" || now.After(rec.ExpiresAt) {
		return pairing.Record{}, sshsecure.Challenge{}, pairing.ErrExpired
	}
	if rec.Status == "used" || rec.Status == "pending" {
		// Record is returned so the caller can tell the client when/how it was consumed.
		return rec, sshsecure.Challenge{}, pairing.ErrUsed
	}
	// One-time CF-… key. After first successful pair, burned.
	if !pairing.MatchHash(Pepper(), key, rec.TokenHash) {
		s.NotePairFailPolicy(sourceIP, rec.InstanceID, pol.FailThreshold, pol.LockMinutes)
		return pairing.Record{}, sshsecure.Challenge{}, pairing.ErrNotFound
	}
	if s.SSH == nil {
		return pairing.Record{}, sshsecure.Challenge{}, sshsecure.ErrFailClosed
	}
	bucket := "cxpair:" + rec.InstanceID + ":" + sourceIP
	if s.rateLimited(bucket, pol.RatePerMin, time.Minute) {
		return pairing.Record{}, sshsecure.Challenge{}, sshsecure.ErrRateLimited
	}
	s.noteHit(bucket)

	username := "connectx"
	if clientID != "" {
		username = "connectx:" + clientID
	}
	chal, err := s.SSH.CreateChallenge(rec.AccountID, rec.InstanceID, "", username, sourceIP, "", "connectx")
	if err != nil {
		return pairing.Record{}, sshsecure.Challenge{}, err
	}
	// Align ConnectX OTP policy on the challenge from Zero Trust auth settings.
	chal.MaxAttempts = pol.OTPAttempts
	chal.ExpiresAt = now.Add(pol.ChallengeTTL)
	_ = s.SSH.Repo.SaveChallenge(chal)

	rec, err = s.Repo.MarkPending(rec.ID, chal.ID, now)
	if err != nil {
		return pairing.Record{}, sshsecure.Challenge{}, err
	}
	s.ClearPairFails(sourceIP)
	return rec, chal, nil
}

// MarkPairingUsed finalizes a one-time pairing key after OTP success.
func (s *Service) MarkPairingUsed(pairingID string) error {
	_, err := s.Repo.MarkUsed(pairingID, time.Now().UTC())
	return err
}

// FindByChallenge returns the pairing record bound to a challenge.
func (s *Service) FindByChallenge(instanceID, challengeID string) (pairing.Record, error) {
	list, err := s.Repo.ListByInstance(instanceID, 100)
	if err != nil {
		return pairing.Record{}, err
	}
	for _, r := range list {
		if r.ChallengeID == challengeID {
			return r, nil
		}
	}
	return pairing.Record{}, pairing.ErrNotFound
}
