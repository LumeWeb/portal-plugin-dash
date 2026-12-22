package keyidentity

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// ChallengeEntry is the stored state for one issued Dash challenge. Unlike
// caip122.ChallengeStore (which stores only a domain string), Dash needs the
// identity, key id, network, and server-clock timestamps bound into the
// signed message so VerifyProof can re-check them (§7 rule 1).
type ChallengeEntry struct {
	Domain     string
	IdentityID string // base58 identity id (canonical account key)
	KeyID      uint32
	Network    string
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// DashChallengeStore mirrors the caip122.ChallengeStore interface shape so a
// future Redis/DB-backed store can be swapped in via Handler.SetStore without
// touching the handler. Single-use semantics: Take atomically deletes.
type DashChallengeStore interface {
	Set(ctx context.Context, nonce string, entry ChallengeEntry, ttl time.Duration) error
	Take(ctx context.Context, nonce string) (ChallengeEntry, bool, error)
	Delete(ctx context.Context, nonce string) error
	Close() error
}

const (
	defaultMaxChallengeEntries = 10000
	reaperInterval             = 60 * time.Second
)

// memoryDashChallengeStore is the in-process default: Pinner runs a single
// instance today, so an in-memory store follows the Ethereum-handler
// precedent. Restart loses pending challenges — recoverable (user retries
// login). If replicas are ever added, swap in a DB-table store before
// enabling them (Redis is not used by portal).
type memoryDashChallengeStore struct {
	mu         sync.RWMutex
	entries    map[string]ChallengeEntry
	maxEntries int
	stopChan   chan struct{}
	closeOnce  sync.Once
}

// NewMemoryDashChallengeStore starts the in-memory store with a background
// reaper. Call Close when done.
func NewMemoryDashChallengeStore() *memoryDashChallengeStore {
	m := &memoryDashChallengeStore{
		entries:    make(map[string]ChallengeEntry),
		maxEntries: defaultMaxChallengeEntries,
		stopChan:   make(chan struct{}),
	}
	go m.reapLoop()
	return m
}

func (m *memoryDashChallengeStore) reapLoop() {
	ticker := time.NewTicker(reaperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.purgeExpired()
		}
	}
}

func (m *memoryDashChallengeStore) purgeExpiredLocked() {
	now := time.Now()
	for nonce, e := range m.entries {
		if now.After(e.ExpiresAt) {
			delete(m.entries, nonce)
		}
	}
}

func (m *memoryDashChallengeStore) purgeExpired() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked()
}

// Set stores a challenge. Expired entries are purged first; if the store is
// still at capacity the write is rejected rather than evicting a live nonce
// an in-flight verification may need (fail closed).
func (m *memoryDashChallengeStore) Set(_ context.Context, nonce string, entry ChallengeEntry, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked()
	if len(m.entries) >= m.maxEntries {
		return fmt.Errorf("dash: challenge store capacity exceeded")
	}
	m.entries[nonce] = entry
	return nil
}

// Take atomically retrieves and deletes a nonce, preventing replay. Returns
// found=false when the nonce is unknown or expired.
func (m *memoryDashChallengeStore) Take(_ context.Context, nonce string) (ChallengeEntry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[nonce]
	if !ok {
		return ChallengeEntry{}, false, nil
	}
	delete(m.entries, nonce)
	if time.Now().After(entry.ExpiresAt) {
		return ChallengeEntry{}, false, nil
	}
	return entry, true, nil
}

func (m *memoryDashChallengeStore) Delete(_ context.Context, nonce string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, nonce)
	return nil
}

func (m *memoryDashChallengeStore) Close() error {
	m.closeOnce.Do(func() { close(m.stopChan) })
	return nil
}
