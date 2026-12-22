// Package keyidentity implements the "dash" core.KeyIdentityHandler:
// Dash Platform identity login via a wallet-signed challenge, verified
// against the dash-identity-verifier oracle.
//
// The handler mirrors the portal core Ethereum-handler precedent (in-memory
// challenge store with SetStore upgrade path, closed-flag under RLock) and
// fails closed everywhere: oracle unreachable or any §7 rule failure means
// no session, with generic browser errors and detailed operator logs.
package keyidentity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcutil/base58"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
	"go.lumeweb.com/portal-plugin-dash/internal/service"
	"go.lumeweb.com/portal/core"
	corekeyidentity "go.lumeweb.com/portal/core/keyidentity"
)

// KeyType is the registered key identity type string.
const KeyType = "dash"

// knownApps lists app policies selectable via metadata (§7 rule 9).
var knownApps = map[string]bool{
	config.AppForge:    true,
	config.AppDashsite: true,
	config.AppPinner:   true,
	config.AppSIWD:     true,
}

// dashMetadata is the typed schema for Dash key identity metadata.
// network is required; key_id is the key the client claims to sign with;
// app selects the bounds policy; dpns_name is display-only (never the
// account key).
type dashMetadata struct {
	Network  string `json:"network"`
	KeyID    uint32 `json:"key_id"`
	App      string `json:"app,omitempty"`
	DPNSName string `json:"dpns_name,omitempty"`
}

// keyFacts bundles everything VerifyProof needs from the oracle for one
// claimed platform key: the key state (§7 rules 4–9), its remaining budget,
// and the on-chain compressed public key hex (frozen oracle v1 contract).
// PubKeyHex == "" means the oracle response omitted public_key
// (drift or older build) — the comparison step fails closed in that case.
type keyFacts struct {
	Key             oracle.Key
	RemainingBudget *uint64
	PubKeyHex       string
}

// Handler implements core.KeyIdentityHandler for Dash Platform identities.
// Configuration is resolved per request from portal's config manager (the
// plugin's service config section), so invalid config fails closed at first
// use and live config changes apply without a restart. The oracle client is
// rebuilt only when the configured URL changes; its metrics are created once
// and shared across rebuilds so PluginInfo.Metrics stays stable.
type Handler struct {
	store          DashChallengeStore
	domainResolver corekeyidentity.DomainResolver
	metrics        *oracle.Metrics

	// resolveFunc resolves the per-request runtime (validated config +
	// oracle client). Production uses h.runtime; tests inject fakes.
	resolveFunc func(ctx core.Context) (*runtime, error)

	// lookupKey fetches platform key state from the oracle. Default uses the
	// resolved client; tests inject fakes to exercise the full pipeline before
	// the contract freezes.
	lookupKey func(ctx core.Context, network, identityID string, keyID uint32) (keyFacts, error)

	clientMu  sync.Mutex
	client    *oracle.Client
	clientURL string

	mu        sync.RWMutex
	closed    bool
	closeOnce sync.Once
}

// runtime bundles the resolved configuration and oracle client for one
// request.
type runtime struct {
	resolved *config.Resolved
	client   *oracle.Client
}

// New builds the dash handler. resolver may be nil (uses portal core domain);
// a custom DomainResolver covers per-app subdomain logic. No configuration is
// needed at construction: the handler resolves it from the request context.
func New(resolver corekeyidentity.DomainResolver) *Handler {
	if resolver == nil {
		resolver = corekeyidentity.CoreDomainResolver()
	}
	h := &Handler{
		store:          NewMemoryDashChallengeStore(),
		domainResolver: resolver,
		metrics:        oracle.NewMetrics(),
	}
	h.resolveFunc = h.runtime
	h.lookupKey = defaultLookupKey(h)
	return h
}

// runtime resolves the plugin config from the request context, validates it,
// and ensures an oracle client for the configured URL (rebuilt only on
// change). Fails closed when config is missing or invalid.
func (h *Handler) runtime(ctx core.Context) (*runtime, error) {
	if ctx == nil || ctx.Config() == nil {
		return nil, fmt.Errorf("dash: config manager unavailable")
	}
	svcCfg := ctx.Config().GetService(service.PluginID, service.ConfigServiceID)
	if svcCfg == nil {
		return nil, fmt.Errorf("dash: plugin config not registered (service %s)", service.ConfigServiceID)
	}
	cfg, ok := svcCfg.(*config.Config)
	if !ok {
		return nil, fmt.Errorf("dash: plugin config has unexpected type %T", svcCfg)
	}
	resolved, err := cfg.Resolve()
	if err != nil {
		return nil, err
	}
	client, err := h.ensureClient(resolved.OracleURL)
	if err != nil {
		return nil, err
	}
	return &runtime{resolved: resolved, client: client}, nil
}

// ensureClient returns the oracle client for url, rebuilding it only when the
// URL changes. Metrics are shared across rebuilds. A failed build still
// errors, so requests fail closed.
func (h *Handler) ensureClient(url string) (*oracle.Client, error) {
	h.clientMu.Lock()
	defer h.clientMu.Unlock()
	if h.client != nil && h.clientURL == url {
		return h.client, nil
	}
	client, err := oracle.New(url, oracle.WithMetrics(h.metrics))
	if err != nil {
		return nil, fmt.Errorf("dash: oracle client: %w", err)
	}
	h.client = client
	h.clientURL = url
	return client, nil
}

// defaultLookupKey fetches the platform key (and its budget when one is set)
// from the oracle so 503/504 surface as unreachable-class errors and §7
// rules 4–9 run against real data. PubKeyHex carries the frozen-contract
// public_key; an empty value (drift) fails closed at the comparison step.
func defaultLookupKey(h *Handler) func(core.Context, string, string, uint32) (keyFacts, error) {
	return func(ctx core.Context, network, identityID string, keyID uint32) (keyFacts, error) {
		rt, err := h.resolveFunc(ctx)
		if err != nil {
			return keyFacts{}, err
		}
		var reqCtx context.Context = context.Background()
		if ctx != nil {
			reqCtx = ctx
		}
		key, err := rt.client.GetKey(reqCtx, network, identityID, keyID)
		if err != nil {
			return keyFacts{}, err
		}
		facts := keyFacts{Key: key, PubKeyHex: key.PublicKey}
		if key.TotalBudget != nil {
			budget, err := rt.client.GetBudget(reqCtx, network, identityID, keyID)
			if err != nil {
				return keyFacts{}, err
			}
			facts.RemainingBudget = budget.RemainingBudget
		}
		return facts, nil
	}
}

// MetricCollectors exposes the oracle metrics for PluginInfo.Metrics. The
// collectors are created once at construction and shared across client
// rebuilds, so they stay valid regardless of config changes.
func (h *Handler) MetricCollectors() []prometheus.Collector {
	return h.metrics.Collectors()
}

// SetStore replaces the challenge store (e.g., a DB-table store before Pinner
// scales to replicas). Mirrors the Ethereum-handler swap semantics: the old
// store is closed after the write lock is released.
func (h *Handler) SetStore(store DashChallengeStore) {
	if store == nil {
		return
	}
	h.mu.Lock()
	old := h.store
	h.store = store
	h.mu.Unlock()
	_ = old.Close()
}

// Close stops the challenge store reaper. Safe to call multiple times; after
// Close, IssueChallenge and VerifyProof return errors.
func (h *Handler) Close() error {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		_ = h.store.Close()
		h.closed = true
		h.mu.Unlock()
	})
	return nil
}

// NormalizeKey validates a Dash Platform identity id (base58, 32 bytes) and
// returns it canonically. The identity id — not the DPNS name, not an
// individual key id — is the account key.
func (h *Handler) NormalizeKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return "", fmt.Errorf("dash: empty identity key")
	}
	decoded := base58.Decode(trimmed)
	if len(decoded) != 32 {
		return "", fmt.Errorf("dash: invalid identity key: must be base58 encoding of 32 bytes")
	}
	return trimmed, nil
}

// ValidateMetadata validates and canonicalizes Dash metadata structure:
// network is required, key_id must be set, and app, if present, must be a
// known policy. The configured-network allowlist is enforced in IssueChallenge
// and VerifyProof, which resolve config from the request context (this method
// has no context).
func (h *Handler) ValidateMetadata(metadata json.RawMessage) (json.RawMessage, error) {
	if len(metadata) == 0 {
		return nil, fmt.Errorf("dash: metadata is required (network and key_id)")
	}
	var m dashMetadata
	if err := json.Unmarshal(metadata, &m); err != nil {
		return nil, fmt.Errorf("dash: invalid metadata JSON: %w", err)
	}
	m.Network = strings.TrimSpace(m.Network)
	if m.Network == "" {
		return nil, fmt.Errorf("dash: network is required")
	}
	if m.KeyID == 0 {
		return nil, fmt.Errorf("dash: key_id is required")
	}
	if m.App != "" && !knownApps[m.App] {
		return nil, fmt.Errorf("dash: unknown app policy %q", m.App)
	}
	canonical, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("dash: failed to canonicalize metadata: %w", err)
	}
	return json.RawMessage(canonical), nil
}

// IssueChallenge generates a one-time challenge and returns the canonical
// message for the wallet to sign. The response shape {"nonce","message"} is
// what portal-plugin-dashboard's generic challenge route expects.
func (h *Handler) IssueChallenge(ctx core.Context, key string, metadata json.RawMessage) ([]byte, error) {
	rt, err := h.resolveFunc(ctx)
	if err != nil {
		return nil, err
	}

	identityID, err := h.NormalizeKey(key)
	if err != nil {
		return nil, err
	}

	validated, err := h.ValidateMetadata(metadata)
	if err != nil {
		return nil, err
	}
	var m dashMetadata
	if err := json.Unmarshal(validated, &m); err != nil {
		return nil, fmt.Errorf("dash: invalid metadata: %w", err)
	}
	if !rt.resolved.IsNetworkAllowed(m.Network) {
		return nil, fmt.Errorf("dash: network %q not in allowlist", m.Network)
	}

	domain := h.domainResolver.ResolveDomain(ctx)
	if domain == "" {
		return nil, fmt.Errorf("dash: cannot determine domain for challenge")
	}

	// Hold the read lock across the whole operation so a concurrent SetStore
	// cannot swap the store mid-issue (Ethereum-handler precedent).
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return nil, fmt.Errorf("dash: handler is closed")
	}

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("dash: failed to generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	now := time.Now() // server-side clock only; client clocks are never trusted
	expires := now.Add(rt.resolved.ChallengeTTL)

	entry := ChallengeEntry{
		Domain:     domain,
		IdentityID: identityID,
		KeyID:      m.KeyID,
		Network:    m.Network,
		IssuedAt:   now,
		ExpiresAt:  expires,
	}
	if err := h.store.Set(ctx, nonce, entry, rt.resolved.ChallengeTTL); err != nil {
		return nil, fmt.Errorf("dash: failed to store challenge: %w", err)
	}

	message := formatChallengeMessage(domain, identityID, m.KeyID, m.Network, nonce, now, expires)
	response, err := json.Marshal(struct {
		Nonce   string `json:"nonce"`
		Message string `json:"message"`
	}{
		Nonce:   nonce,
		Message: message,
	})
	if err != nil {
		return nil, fmt.Errorf("dash: failed to marshal challenge response: %w", err)
	}

	// Operator audit trail (v1): handler-only plugins have no DB or event bus,
	// so audit = structured operator logs. Identity ids are public chain state;
	// never log secrets. Durable audit (queue/DB) lands with a service-capable
	// version or a core event convention (none exists today).
	h.logAudit(ctx, "challenge issued",
		zap.String("domain", domain),
		zap.String("identity_id", identityID),
		zap.Uint32("key_id", m.KeyID),
		zap.String("network", m.Network),
		zap.String("app", m.App),
		zap.String("dpns_name", truncateForLog(m.DPNSName)),
	)

	return response, nil
}

// formatChallengeMessage builds the canonical sign-in message (§6.1 template,
// portal-defined — ecosystem wallets use App Connect v2 encrypted payloads, so
// no external SIWD-style message exists to align with).
// Field order and labels are part of the wallet contract:
// keep them explicit and versioned; never sign arbitrary JSON.
func formatChallengeMessage(domain, identityID string, keyID uint32, network, nonce string, issued, expires time.Time) string {
	return fmt.Sprintf(
		"%[1]s wants you to sign in with your Dash identity.\n"+
			"\n"+
			"Domain: %[2]s\n"+
			"Identity: %[3]s\n"+
			"Key: %[4]d\n"+
			"Network: %[5]s\n"+
			"Nonce: %[6]s\n"+
			"Issued At: %[7]s\n"+
			"Expiration Time: %[8]s",
		domain, domain, identityID, keyID, network, nonce,
		issued.UTC().Format(time.RFC3339),
		expires.UTC().Format(time.RFC3339),
	)
}

// VerifyProof runs the §7 pipeline end to end: challenge re-check, canonical
// message field binding, secp256k1 recovery over SHA256d(message), key-state
// policy (rules 4–9), and signer comparison against the on-chain public key
// (frozen oracle v1 contract). If the oracle omits public_key
// (drift or older build), verification fails closed with ErrPublicKeyUnavailable
// — never a session from partial verification. Any failure produces no session
// and no account mutation; details go to operator logs.
func (h *Handler) VerifyProof(ctx core.Context, key string, metadata json.RawMessage, proof []byte) error {
	var payload proofPayload
	if err := json.Unmarshal(proof, &payload); err != nil || payload.Message == "" || payload.Signature == "" {
		h.logVerifyFailure(ctx, "malformed proof payload", zap.Error(err))
		return ErrBadProofPayload
	}

	rt, err := h.resolveFunc(ctx)
	if err != nil {
		h.logVerifyFailure(ctx, "config unavailable", zap.Error(err))
		return err
	}

	identityID, err := h.NormalizeKey(key)
	if err != nil {
		h.logVerifyFailure(ctx, "invalid claimed key", zap.Error(err))
		return err
	}

	validated, err := h.ValidateMetadata(metadata)
	if err != nil {
		h.logVerifyFailure(ctx, "invalid metadata", zap.Error(err))
		return err
	}
	var m dashMetadata
	if err := json.Unmarshal(validated, &m); err != nil {
		h.logVerifyFailure(ctx, "invalid metadata", zap.Error(err))
		return err
	}
	if !rt.resolved.IsNetworkAllowed(m.Network) {
		h.logVerifyFailure(ctx, "network not in allowlist", zap.String("network", m.Network))
		return fmt.Errorf("dash: network %q not in allowlist", m.Network)
	}

	domain := h.domainResolver.ResolveDomain(ctx)
	if domain == "" {
		h.logVerifyFailure(ctx, "cannot determine domain")
		return fmt.Errorf("dash: cannot determine domain for proof")
	}

	fields, err := parseChallengeMessage(payload.Message)
	if err != nil {
		h.logVerifyFailure(ctx, "unparseable challenge message", zap.Error(err))
		return err
	}

	// §7 rule 1: bind the signed message to this login attempt — domain,
	// identity, key, and network must all match the request.
	if fields.IdentityID != identityID ||
		fields.Network != m.Network ||
		fields.KeyID != m.KeyID ||
		!strings.EqualFold(fields.Domain, domain) {
		h.logVerifyFailure(ctx, "challenge message does not match login request",
			zap.String("identity_id", identityID), zap.Uint32("key_id", m.KeyID), zap.String("network", m.Network))
		return ErrChallengeInvalid
	}

	// Consume the challenge exactly once under the read lock. The lock covers
	// only store access: the oracle lookups below can take tens of seconds at
	// worst, and holding the lock across them would block Close()/SetStore
	// writer locks. A SetStore swap after Take is harmless — everything
	// downstream of nonce consumption is store-independent.
	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return fmt.Errorf("dash: handler is closed")
	}

	entry, found, err := h.store.Take(ctx, fields.Nonce)
	h.mu.RUnlock()
	if err != nil || !found {
		h.logVerifyFailure(ctx, "unknown, replayed, or expired challenge", zap.String("nonce", fields.Nonce))
		return ErrChallengeInvalid
	}
	if entry.Domain != domain || entry.IdentityID != identityID ||
		entry.KeyID != m.KeyID || entry.Network != m.Network {
		h.logVerifyFailure(ctx, "stored challenge does not match login request", zap.String("nonce", fields.Nonce))
		return ErrChallengeInvalid
	}

	// §7 rule 2: recover the signer over the Dash signing preimage.
	hash := dashHash([]byte(payload.Message))
	candidates, err := decodeSignatureBytes(payload.Signature)
	if err != nil {
		h.logVerifyFailure(ctx, "undecodable signature", zap.Error(err))
		return err
	}
	pubkeys, err := recoverCandidates(candidates, hash)
	if err != nil {
		h.logVerifyFailure(ctx, "signature recovery failed", zap.Error(err))
		return err
	}

	// §7 rules 3–9: platform key state from the oracle, then policy.
	facts, err := h.lookupKey(ctx, m.Network, identityID, m.KeyID)
	if err != nil {
		h.logVerifyFailure(ctx, "oracle key check failed", zap.Error(err))
		return err
	}
	// §7 rule 9 app policy is server-side truth, not client metadata: this
	// plugin is Pinner's SSO, so bounds configured for pinner apply to every
	// challenge-flow login. Omitting or claiming another app in the metadata
	// cannot opt a caller out of the operator's bounds restriction (same
	// stance as the connect flow, which pins AppPolicy to pinner).
	policyApp := config.AppPinner
	if policyErr := EvaluateKeyPolicy(KeyFacts{Key: facts.Key, RemainingBudget: facts.RemainingBudget, App: policyApp}, rt.resolved.AppContracts, time.Now()); policyErr != nil {
		h.logVerifyFailure(ctx, "key-state policy rejected the key", zap.Error(policyErr))
		return policyErr
	}

	// Drift gate: an older/drifted oracle without public_key → fail closed.
	if facts.PubKeyHex == "" {
		h.logVerifyFailure(ctx, "oracle exposes no public_key; verification refused (contract drift)")
		return ErrPublicKeyUnavailable
	}

	expected := strings.ToLower(strings.TrimSpace(facts.PubKeyHex))
	matched := false
	for _, pub := range pubkeys {
		if compressedPubKeyHex(pub) == expected {
			matched = true
			break
		}
	}
	if !matched {
		h.logVerifyFailure(ctx, "recovered signer does not match platform key",
			zap.String("identity_id", identityID), zap.Uint32("key_id", m.KeyID), zap.Int("candidates", len(pubkeys)))
		return ErrKeyMismatch
	}

	// Operator audit trail: proof verified — the dashboard proceeds to link or
	// log in (anon provisioning via the framework's WithInternalAnonEmail opt-in).
	h.logAudit(ctx, "proof verified",
		zap.String("domain", domain),
		zap.String("identity_id", identityID),
		zap.Uint32("key_id", m.KeyID),
		zap.String("network", m.Network),
		zap.String("app", m.App),
		zap.String("dpns_name", truncateForLog(m.DPNSName)),
	)
	return nil
}

// maxLogFieldLen bounds untrusted fields in operator logs. dpns_name arrives
// with the login request; route-layer size caps are assumed upstream, but this
// cap keeps log inflation bounded regardless.
const maxLogFieldLen = 128

func truncateForLog(s string) string {
	if len(s) <= maxLogFieldLen {
		return s
	}
	return s[:maxLogFieldLen] + "…"
}

// logAudit writes the operator-facing audit line. Nil-safe for tests; the
// dashboard and core add their own request-scoped logging around handler calls.
func (h *Handler) logAudit(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil {
		return
	}
	logger := ctx.Logger()
	if logger == nil {
		return
	}
	logger.Info("dash: "+msg, fields...)
}

// logVerifyFailure writes operator-only detail. Browser-facing errors stay
// generic (the dashboard maps verification failures to "could not sign you in").
func (h *Handler) logVerifyFailure(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil {
		return
	}
	logger := ctx.Logger()
	if logger == nil {
		return
	}
	logger.Error("dash: proof verification failed", fields...)
}
