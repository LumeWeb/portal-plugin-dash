package keyidentity

import (
	"sync"
	"time"
)

const (
	// verifiedProofTTL bounds how long a verified proof may wait for the next
	// poll. It matches the auth request lifetime window: a proof that cannot be
	// collected in time simply expires and the request fails closed.
	verifiedProofTTL = 5 * time.Minute

	// maxVerifiedProofs caps the store so a flooded proof route cannot grow it
	// without bound; record then fails closed and clients retry later.
	maxVerifiedProofs = 4096
)

type verifiedEntry struct {
	expiresAt time.Time
}

// verifiedProofStore holds one-shot "proof verified" markers keyed by auth
// request id. Entries expire after the TTL and are swept lazily on every
// record; take consumes an entry exactly once.
type verifiedProofStore struct {
	mu      sync.Mutex
	ttl     time.Duration
	cap     int
	entries map[string]verifiedEntry
}

func newVerifiedProofStore(ttl time.Duration, cap int) *verifiedProofStore {
	return &verifiedProofStore{ttl: ttl, cap: cap, entries: make(map[string]verifiedEntry)}
}

// record stores a verified marker for requestID. It returns false (and stores
// nothing) when the store is at capacity after sweeping expired entries.
func (s *verifiedProofStore) record(requestID string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(now)
	if len(s.entries) >= s.cap {
		return false
	}
	s.entries[requestID] = verifiedEntry{expiresAt: now.Add(s.ttl)}
	return true
}

// take consumes the marker for requestID, returning true only when a live
// (unexpired) entry existed. Expired entries are removed and reported as
// absent, so an idle request can never complete late.
func (s *verifiedProofStore) take(requestID string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[requestID]
	if !ok {
		return false
	}
	delete(s.entries, requestID)
	return now.Before(entry.expiresAt)
}

func (s *verifiedProofStore) purgeLocked(now time.Time) {
	for id, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			delete(s.entries, id)
		}
	}
}

type requestBinding struct {
	key       string
	expiresAt time.Time
}

// requestBindings remembers, per pending auth request, the normalized identity
// key the request asserts at Create. IngestProof requires a submitted proof to
// be for that exact key: without the binding any valid proof could complete
// any request, letting a holder of one key finish a sign-in asserting another
// identity (account takeover). Each entry expires with its request's challenge
// TTL and is swept lazily; the cap bounds memory under a create flood, and set
// then fails closed. take consumes an entry exactly once.
type requestBindings struct {
	mu      sync.Mutex
	cap     int
	entries map[string]requestBinding
}

func newRequestBindings(cap int) *requestBindings {
	return &requestBindings{cap: cap, entries: make(map[string]requestBinding)}
}

// set binds requestID to key until now+ttl. It returns false (and stores
// nothing) when the store is at capacity after sweeping expired entries.
func (s *requestBindings) set(requestID, key string, ttl time.Duration) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(now)
	if len(s.entries) >= s.cap {
		return false
	}
	s.entries[requestID] = requestBinding{key: key, expiresAt: now.Add(ttl)}
	return true
}

// peek returns the bound key for a live entry without consuming it. Expired
// entries are removed and reported as absent, so a proof can never bind to an
// expired request.
func (s *requestBindings) peek(requestID string) (string, bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[requestID]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expiresAt) {
		delete(s.entries, requestID)
		return "", false
	}
	return entry.key, true
}

// take consumes the binding for requestID (when a request completes or is
// cleaned up), returning true only when a live entry existed.
func (s *requestBindings) take(requestID string) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[requestID]
	if !ok {
		return false
	}
	delete(s.entries, requestID)
	return now.Before(entry.expiresAt)
}

func (s *requestBindings) purgeLocked(now time.Time) {
	for id, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			delete(s.entries, id)
		}
	}
}
