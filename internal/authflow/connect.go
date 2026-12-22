// Package authflow's connect.go implements the Dash App Connect v2 sign-in
// flow as a portal core AuthFlow plugin ("dash-connect"), distinct from the
// challenge-based "dash" flow in internal/keyidentity: that one proves
// possession of an already-registered key by signing a challenge in-app; this
// one lets a Dash wallet approve out-of-band and grants fresh session keys,
// published as an on-chain loginKeyResponse document the flow polls for.
//
// Lifecycle (per the portal core AuthFlow contract):
//
//	Create  generates a fresh secp256k1 ephemeral keypair per request, encodes
//	        the App Connect v2 request (codec.go), and returns the
//	        dashpay://connect presentation. Per-request state is keyed by the
//	        framework-injected request id (core.AuthOptRequestID) so Poll can
//	        find it. Nothing is issued or asserted here beyond the presentation.
//	Poll    queries the oracle for loginKeyResponse documents indexed by
//	        hash160(appEphPub); an empty result is a proved absence (stay
//	        pending). A candidate is accepted only after the envelope decrypts
//	        under the ephemeral key and every granted session key is verified on
//	        chain (DIP "App Processing of connect" rules), stashing the verified
//	        grant for CompletionPayload.
//	CompletionPayload delivers {"type":"dash","key":<base58 responder>,"metadata":…}
//	        as the request's asserted identity — exactly the shape dashboard
//	        dispatch decodes — then discards the flow's pending state (completion
//	        never invokes CleanupRequest; the flow cleans up itself here).
//	CleanupRequest discards pending state when the framework ends a request
//	        without the flow's involvement: persistence failure after Create,
//	        expiry, or cancellation.
//
// Fail closed everywhere: an unreachable oracle, a malformed response, a
// decrypt failure, an unclassifiable slot, or a policy violation never yields a
// completion; repeated failures expire the request through the framework's
// poll-failure path. Identity and key state are never cached beyond the pending
// window.
package authflow

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	base58 "github.com/mr-tron/base58"
	"go.lumeweb.com/portal/core"
	"go.uber.org/zap"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
)

const (
	// FlowTypeConnect is the auth request type this flow serves. It is distinct
	// from the challenge-based "dash" flow (internal/keyidentity): same account
	// key namespace ("dash" in the payload), different presentation and
	// completion source.
	FlowTypeConnect = "dash-connect"

	// OutcomeApproved is the only terminal outcome: a verified wallet approval.
	// A declined request publishes no response document, so it stays pending
	// until the framework expires it — there is no terminal "declined".
	OutcomeApproved = "approved"

	// AppConnectContractID is the App Connect system contract that carries
	// loginKeyResponse documents. It is the same id on every network and is
	// active at Platform protocol version 14.
	AppConnectContractID = "H8F9mP1BM55TE1ShsxPZHzhyinaMdY9bMmP85mkDhcJJ"

	// LoginKeyResponseDocType is the document type wallets publish approvals under.
	LoginKeyResponseDocType = "loginKeyResponse"

	// maxFreshness is the DIP staleness window: a request whose CREATED_AT is
	// more than 10 minutes old is stale for wallets, so the flow must not outlive
	// it. RequestTTL is validated against this bound.
	maxFreshness = 10 * time.Minute

	// maxCandidates caps the document query limit. More than one candidate means
	// several identities answered the same request — refuse to choose; picking
	// among them is a user-confirmation concern (DIP "Identity confirmation").
	maxCandidates = 5

	// expiryGuard rejects session keys expiring within this window of now, per
	// DIP rule 8 ("no key expires within one hour of the latest block time").
	// Wall clock stands in for block time; wallets default lifetimes to ≥30 days.
	expiryGuard = time.Hour

	// cleanupGrace keeps expired pending entries recoverable briefly before the
	// store's lazy sweep drops them (a completion in flight must still find them).
	cleanupGrace = time.Minute

	// maxPendingEntries bounds plugin-side state; Create fails closed when full.
	maxPendingEntries = 1024
)

var (
	// ErrInvalidConfig means the flow was constructed with unusable parameters.
	ErrInvalidConfig = errors.New("dash-connect: invalid flow configuration")
	// ErrStateGone means Poll or CompletionPayload found no pending state for a
	// request the framework still believes is active. Fail closed; the framework
	// expires such requests through its poll-failure path.
	ErrStateGone = errors.New("dash-connect: pending state missing")
	// ErrAmbiguousCandidates means several identities answered one request. The
	// flow refuses to choose between them (wrong-identity login risk); the
	// request expires unless a future confirmed-choice surface resolves it.
	ErrAmbiguousCandidates = errors.New("dash-connect: multiple candidate responses")
	// errKeyNotVisible is an internal sentinel: the response decrypted but a
	// granted session key is not yet visible in the oracle's identity state.
	// DIP: retry for a few seconds (node lag) — Poll reports pending, not error.
	errKeyNotVisible = errors.New("dash-connect: granted key not yet visible")
)

// BindingConfig describes the single AUTH_BINDING the flow requests. v1 is
// login-only with exactly one binding; multi-binding grants arrive with a
// later, separate capability-holding flow type.
type BindingConfig struct {
	// Kind is "singleContract", "documentType", or "contractGroup".
	Kind string
	// ContractIDHex is the raw 32-byte contract (or group) id, lowercase hex.
	ContractIDHex string
	// Level is "HIGH" or "CRITICAL"; granted keys must carry exactly this level.
	Level string
	// TotalBudget is the proposed lifetime budget in credits; a contractGroup
	// binding must carry a non-zero value (codec rule).
	TotalBudget uint64
	// ExpiresAtMs is the proposed expiry as Platform block milliseconds since
	// the Unix epoch; 0 means no proposal.
	ExpiresAtMs uint64
	// Name is required only for documentType bindings.
	Name string
}

// Config is the flow's construction configuration. Framework-native loading
// (plugin config fields → resolved values) is wired at registration; tests and
// early callers construct it directly.
type Config struct {
	// Network is "mainnet", "testnet", or "devnet".
	Network string
	// AppLabel is the unverified app name shown to the wallet (≤ 64 bytes).
	AppLabel string
	// AppIDHex is the app's raw 32-byte contract id, lowercase hex.
	AppIDHex string
	// Binding is the single requested AUTH_BINDING.
	Binding BindingConfig
	// CallbackURL, when non-empty, must be an https URL carried in the carrier
	// as an advisory nudge only.
	CallbackURL string
	// AppPolicy names the app for stored key metadata (one of the config
	// package's app policy constants); defaults to "pinner" when empty.
	AppPolicy string
	// RequestTTL bounds the request lifetime; defaults to maxFreshness (10 min)
	// and must not exceed it (wallets mark older requests stale).
	RequestTTL time.Duration
}

func (c Config) withDefaults() Config {
	if c.RequestTTL <= 0 {
		c.RequestTTL = maxFreshness
	}
	if strings.TrimSpace(c.AppPolicy) == "" {
		c.AppPolicy = config.AppPinner
	}
	return c
}

// validate checks structural correctness and the DIP bounds the codec would
// also enforce, so construction fails early with a clear reason.
func (c Config) validate() error {
	switch c.Network {
	case NetworkMainnet, NetworkTestnet, NetworkDevnet:
	default:
		return fmt.Errorf("%w: network %q", ErrInvalidConfig, c.Network)
	}
	if len(c.AppLabel) > maxLabelLen {
		return fmt.Errorf("%w: app label exceeds %d bytes", ErrInvalidConfig, maxLabelLen)
	}
	if _, err := decodeContractHex(c.AppIDHex); err != nil {
		return fmt.Errorf("%w: app id: %w", ErrInvalidConfig, err)
	}
	if c.AppIDHex != strings.ToLower(c.AppIDHex) {
		return fmt.Errorf("%w: app id must be lowercase hex", ErrInvalidConfig)
	}
	if err := c.Binding.validate(); err != nil {
		return err
	}
	if c.CallbackURL != "" && !strings.HasPrefix(strings.ToLower(c.CallbackURL), "https://") {
		return fmt.Errorf("%w: callback must be an https URL", ErrInvalidConfig)
	}
	switch c.AppPolicy {
	case config.AppForge, config.AppDashsite, config.AppPinner, config.AppSIWD:
	default:
		return fmt.Errorf("%w: unknown app policy %q", ErrInvalidConfig, c.AppPolicy)
	}
	if c.RequestTTL > maxFreshness {
		return fmt.Errorf("%w: request TTL %s exceeds the %s freshness window", ErrInvalidConfig, c.RequestTTL, maxFreshness)
	}
	return nil
}

func (b BindingConfig) validate() error {
	if _, err := decodeContractHex(b.ContractIDHex); err != nil {
		return fmt.Errorf("%w: binding contract id: %w", ErrInvalidConfig, err)
	}
	if b.ContractIDHex != strings.ToLower(b.ContractIDHex) {
		return fmt.Errorf("%w: binding contract id must be lowercase hex", ErrInvalidConfig)
	}
	switch b.Kind {
	case "singleContract", "documentType", "contractGroup":
	default:
		return fmt.Errorf("%w: binding kind %q", ErrInvalidConfig, b.Kind)
	}
	switch b.Level {
	case "HIGH", "CRITICAL":
	default:
		return fmt.Errorf("%w: binding level %q", ErrInvalidConfig, b.Level)
	}
	if b.Kind == "contractGroup" && b.TotalBudget == 0 {
		return fmt.Errorf("%w: contractGroup binding must carry a non-zero budget", ErrInvalidConfig)
	}
	if b.Kind == "documentType" && strings.TrimSpace(b.Name) == "" {
		return fmt.Errorf("%w: documentType binding requires a name", ErrInvalidConfig)
	}
	return nil
}

func decodeContractHex(s string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("not hex: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("contract id must be 32 bytes, got %d", len(raw))
	}
	return raw, nil
}

// verifiedGrant is the on-chain-verified state Poll stashes for CompletionPayload.
type verifiedGrant struct {
	ownerIDHex     string // lowercase hex identity id, as the oracle reports it
	ownerIDRaw     [32]byte
	ownerIDBase58  string // the account key: base58 of the raw identity id
	grantedKeyID   uint32 // the classified session key's registered key id
	grantedKeyType string
}

// pendingEntry is one request's flow-side state, keyed by the framework
// request id. appPriv never leaves the process: it is not serialized into the
// presentation, logs, or the completion payload.
type pendingEntry struct {
	appPriv    *btcec.PrivateKey
	appEphPub  []byte   // 33-byte compressed
	appEphHash [20]byte // hash160(appEphPub), the polling index key
	expiresAt  time.Time
	verified   *verifiedGrant // set by Poll on approval; consumed by CompletionPayload
}

// pendingStore holds per-request state with a lazy TTL sweep. It is bounded:
// Create fails closed when full rather than evicting live requests.
type pendingStore struct {
	mu      sync.Mutex
	entries map[string]*pendingEntry
}

func newPendingStore() *pendingStore {
	return &pendingStore{entries: make(map[string]*pendingEntry)}
}

func (s *pendingStore) set(id string, e *pendingEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(time.Now())
	if len(s.entries) >= maxPendingEntries {
		return fmt.Errorf("dash-connect: pending store full (%d entries), retry later", maxPendingEntries)
	}
	s.entries[id] = e
	return nil
}

func (s *pendingStore) get(id string) *pendingEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(time.Now())
	return s.entries[id]
}

func (s *pendingStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, id)
}

// sweepLocked drops entries past expiry plus the cleanup grace. Callers hold s.mu.
func (s *pendingStore) sweepLocked(now time.Time) {
	for id, e := range s.entries {
		if now.After(e.expiresAt.Add(cleanupGrace)) {
			delete(s.entries, id)
		}
	}
}

// ConnectFlow implements core.AuthFlow, core.AuthFlowCompletionPayloader, and
// core.AuthFlowRequestCleanup for Dash App Connect v2 sign-in. Configuration
// and the oracle client are either fixed at construction (tests) or resolved
// per call through a FlowResolver (production: framework config is not
// available at plugin registration time).
type ConnectFlow struct {
	cfg      Config
	client   *oracle.Client
	resolver FlowResolver
	store    *pendingStore
}

// FlowResolver supplies per-call flow configuration and an oracle client.
type FlowResolver interface {
	Resolve(ctx core.Context) (Config, *oracle.Client, error)
}

var (
	_ core.AuthFlow                    = (*ConnectFlow)(nil)
	_ core.AuthFlowCompletionPayloader = (*ConnectFlow)(nil)
	_ core.AuthFlowRequestCleanup      = (*ConnectFlow)(nil)
)

// NewConnectFlow validates cfg and builds the flow over a fixed oracle client.
// The client is injected so tests run against a fake sidecar.
func NewConnectFlow(cfg Config, client *oracle.Client) (*ConnectFlow, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: oracle client is required", ErrInvalidConfig)
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &ConnectFlow{cfg: cfg, client: client, store: newPendingStore()}, nil
}

// NewConnectFlowWithResolver builds a flow that resolves its configuration and
// oracle client per call — production wiring. Every resolution is validated,
// so a config change that breaks the flow fails closed at call time rather
// than guessing.
func NewConnectFlowWithResolver(resolver FlowResolver) *ConnectFlow {
	if resolver == nil {
		panic("dash-connect: nil FlowResolver")
	}
	return &ConnectFlow{resolver: resolver, store: newPendingStore()}
}

// runtime returns the effective configuration and oracle client for this call:
// fixed values in static mode, resolved-and-validated values otherwise.
func (f *ConnectFlow) runtime(ctx core.Context) (Config, *oracle.Client, error) {
	if f.client != nil {
		return f.cfg, f.client, nil
	}
	cfg, client, err := f.resolver.Resolve(ctx)
	if err != nil {
		return Config{}, nil, err
	}
	if client == nil {
		return Config{}, nil, fmt.Errorf("%w: resolver returned no oracle client", ErrInvalidConfig)
	}
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return Config{}, nil, err
	}
	return cfg, client, nil
}

// Type returns the flow type identifier.
func (f *ConnectFlow) Type() string { return FlowTypeConnect }

// TerminalOutcomes lists the outcomes this flow can report. Only a verified
// approval is terminal; absence of a response stays pending until expiry.
func (f *ConnectFlow) TerminalOutcomes() []string { return []string{OutcomeApproved} }

// presentation is what the creating client displays (QR payload + label data).
type presentation struct {
	URI     string `json:"uri"`
	Network string `json:"network"`
}

// Create generates the ephemeral keypair, encodes the App Connect v2 request,
// and returns the dashpay://connect presentation. It issues and asserts nothing
// beyond the presentation: no identity is claimed, no session exists yet.
func (f *ConnectFlow) Create(ctx core.Context, opts map[string]any) (json.RawMessage, time.Time, error) {
	id, ok := opts[core.AuthOptRequestID].(string)
	if !ok || strings.TrimSpace(id) == "" {
		return nil, time.Time{}, fmt.Errorf("%w: framework did not inject %s", ErrInvalidConfig, core.AuthOptRequestID)
	}

	cfg, _, err := f.runtime(ctx)
	if err != nil {
		f.logFailure(ctx, "dash-connect: create failed to resolve configuration", zap.Error(err))
		return nil, time.Time{}, err
	}

	hint, err := identityHint(opts)
	if err != nil {
		f.logFailure(ctx, "dash-connect: create rejected asserted identity", zap.Error(err))
		return nil, time.Time{}, err
	}

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("dash-connect: generate ephemeral key: %w", err)
	}
	appEphPub := priv.PubKey().SerializeCompressed()
	appEphHash := Hash160(appEphPub)

	body, err := EncodeRequest(RequestParams{
		AppEphPub:    appEphPub,
		AppID:        mustContract(cfg.AppIDHex),
		Label:        cfg.AppLabel,
		IdentityHint: hint,
		// Deterministic CONNECTION_ID: lets wallets supersede a user's previous
		// grant for the same (identity, appId, connection) instead of piling up
		// session keys and Connections-page entries on every sign-in.
		ConnectionID: connectionID(cfg.AppIDHex, cfg.Network),
		Bindings:     []AuthBinding{cfg.Binding.toAuthBinding()},
		CreatedAtMs:  uint64(time.Now().UnixMilli()),
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("dash-connect: encode request: %w", err)
	}
	uri, err := ConnectURI(cfg.Network, body, cfg.CallbackURL)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("dash-connect: build carrier: %w", err)
	}

	now := time.Now()
	expiresAt := now.Add(cfg.RequestTTL)
	entry := &pendingEntry{
		appPriv:    priv,
		appEphPub:  appEphPub,
		appEphHash: appEphHash,
		expiresAt:  expiresAt,
	}
	if err := f.store.set(id, entry); err != nil {
		return nil, time.Time{}, err
	}

	pres, err := json.Marshal(presentation{URI: uri, Network: cfg.Network})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("dash-connect: marshal presentation: %w", err)
	}
	f.logAudit(ctx, "dash-connect: request created",
		zap.String("request_id", id), zap.String("network", cfg.Network))
	return pres, expiresAt, nil
}

// identityHint extracts an optional declared responder from the asserted
// identity create option. The account-key namespace is "dash" (the key
// identity registry); a malformed or foreign assertion fails closed rather
// than being silently dropped, because the caller expected that identity to
// answer. Absent option means anonymous-first: no hint is sent.
func identityHint(opts map[string]any) ([]byte, error) {
	raw, ok := opts[core.AuthOptAssertedIdentity]
	if !ok || raw == nil {
		return nil, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("dash-connect: asserted identity is not encodable: %w", err)
	}
	var a struct {
		Type string `json:"type"`
		Key  string `json:"key"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("dash-connect: asserted identity is malformed: %w", err)
	}
	if strings.TrimSpace(a.Type) != "dash" {
		return nil, fmt.Errorf("dash-connect: asserted identity type %q is not the dash account namespace", a.Type)
	}
	decoded, err := base58.Decode(strings.TrimSpace(a.Key))
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("dash-connect: asserted identity key is not a base58 32-byte identity id")
	}
	return decoded, nil
}

// Poll asks the oracle whether a loginKeyResponse appeared for this request's
// ephemeral key hash and verifies it fully before reporting approval. Pending
// (empty outcome) covers proved absence, node lag on granted keys, and wall
// clock beyond the flow window; errors cover unreachable sources and permanent
// verification failures, which the framework counts toward expiry.
func (f *ConnectFlow) Poll(ctx core.Context, id string) (string, error) {
	entry := f.store.get(id)
	if entry == nil {
		return "", fmt.Errorf("%w: request %s", ErrStateGone, id)
	}
	if !time.Now().Before(entry.expiresAt) {
		// The framework expires first; defensively stay pending.
		return "", nil
	}

	cfg, client, err := f.runtime(ctx)
	if err != nil {
		f.logFailure(ctx, "dash-connect: poll failed to resolve configuration",
			zap.String("request_id", id), zap.Error(err))
		return "", err
	}

	result, err := client.QueryDocuments(ctx, oracle.DocumentsQuery{
		ContractID:   AppConnectContractID,
		DocumentType: LoginKeyResponseDocType,
		Filter: map[string]any{
			"appEphemeralPubKeyHash": oracle.ByteArrayFilter(base64.StdEncoding.EncodeToString(entry.appEphHash[:])),
		},
		Limit:   maxCandidates,
		Network: cfg.Network,
	})
	if err != nil {
		return "", fmt.Errorf("dash-connect: query responses: %w", err)
	}
	switch {
	case len(result.Documents) == 0:
		return "", nil // proved absence: keep polling until expiry
	case len(result.Documents) > 1:
		f.logFailure(ctx, "dash-connect: refusing to choose among candidate responses",
			zap.String("request_id", id), zap.Int("count", len(result.Documents)))
		return "", fmt.Errorf("%w: %d candidates for one request", ErrAmbiguousCandidates, len(result.Documents))
	}

	grant, err := f.verifyCandidate(ctx, entry, result.Documents[0], cfg, client)
	if err != nil {
		if errors.Is(err, errKeyNotVisible) {
			// Node lag: DIP says retry for a few seconds; stay pending.
			return "", nil
		}
		f.logFailure(ctx, "dash-connect: candidate rejected", zap.String("request_id", id), zap.Error(err))
		return "", err
	}

	entry.verified = grant
	f.logAudit(ctx, "dash-connect: response verified",
		zap.String("request_id", id),
		zap.String("identity_id", grant.ownerIDBase58),
		zap.Uint32("granted_key_id", grant.grantedKeyID))
	return OutcomeApproved, nil
}

// verifyCandidate runs the DIP verification rules against one response
// document: envelope decryption, on-chain slot classification, key policy, and
// budget. It returns errKeyNotVisible when a granted key is not yet visible
// (retryable), and other errors are permanent rejections.
func (f *ConnectFlow) verifyCandidate(ctx core.Context, entry *pendingEntry, doc oracle.Document, cfg Config, client *oracle.Client) (*verifiedGrant, error) {
	ownerIDHex := strings.ToLower(strings.TrimSpace(doc.OwnerID))
	ownerRaw, err := hex.DecodeString(ownerIDHex)
	if err != nil || len(ownerRaw) != 32 {
		return nil, fmt.Errorf("%w: document owner_id %q is not a 32-byte hex identity id", oracle.ErrBadResponse, doc.OwnerID)
	}
	var ownerID [32]byte
	copy(ownerID[:], ownerRaw)

	// Cross-check the index field even though the query already filtered on it.
	hashField, err := docByteField(doc, "appEphemeralPubKeyHash")
	if err != nil {
		return nil, err
	}
	if !equalBytes(hashField, entry.appEphHash[:]) {
		return nil, fmt.Errorf("%w: document appEphemeralPubKeyHash does not match the request", oracle.ErrBadResponse)
	}
	walletPubBytes, err := docByteField(doc, "walletEphemeralPubKey")
	if err != nil {
		return nil, err
	}
	walletPub, err := btcec.ParsePubKey(walletPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: walletEphemeralPubKey is not a valid compressed key: %v", oracle.ErrBadResponse, err)
	}
	encrypted, err := docByteField(doc, "encryptedPayload")
	if err != nil {
		return nil, err
	}

	slots, err := DecryptPayload(encrypted, entry.appPriv, walletPub, entry.appEphHash, ownerID)
	if err != nil {
		// Wrong identity, wrong request, or corrupted record: permanent.
		return nil, fmt.Errorf("dash-connect: decrypt envelope: %w", err)
	}
	// v1 requests exactly one authentication binding and no encryption
	// bindings; the schema guarantees n ≥ 1, so exactly one slot is expected.
	if len(slots) != 1 {
		return nil, fmt.Errorf("%w: payload carries %d slots for a single-binding request", oracle.ErrBadResponse, len(slots))
	}

	slotPub, err := SlotPublicKey(slots[0])
	if err != nil {
		return nil, fmt.Errorf("dash-connect: slot is not a valid secp256k1 key: %w", err)
	}
	compressed := slotPub.SerializeCompressed()

	keysResult, err := client.ListKeys(ctx, cfg.Network, ownerIDHex)
	if err != nil {
		return nil, fmt.Errorf("dash-connect: list approver keys: %w", err)
	}
	matched, found, err := matchRegisteredKey(keysResult.Keys, compressed)
	if err != nil {
		return nil, err
	}
	if !found {
		// Not yet visible on this node: retryable (DIP: retry for a few seconds).
		return nil, errKeyNotVisible
	}

	if err := f.checkGrantedKey(ctx, matched, ownerIDHex, cfg, client); err != nil {
		return nil, err
	}

	return &verifiedGrant{
		ownerIDHex:     ownerIDHex,
		ownerIDRaw:     ownerID,
		ownerIDBase58:  base58.Encode(ownerRaw),
		grantedKeyID:   matched.KeyID,
		grantedKeyType: matched.KeyType,
	}, nil
}

// matchRegisteredKey classifies a decrypted slot key by finding it on chain:
// by point for ECDSA_SECP256K1 registrations, by hash160 of the point for
// ECDSA_HASH160 (both shipped wallet generations register these; Platform
// refuses new ECDSA_HASH160 keys only from protocol version 16). Other key
// types can never carry these slots and are skipped. A malformed oracle value
// is a contract violation, not a skip.
func matchRegisteredKey(keys []oracle.Key, compressed []byte) (*oracle.Key, bool, error) {
	digest := Hash160(compressed)
	for i := range keys {
		k := &keys[i]
		switch k.KeyType {
		case "ECDSA_SECP256K1":
			if strings.EqualFold(strings.TrimSpace(k.PublicKey), hex.EncodeToString(compressed)) {
				return k, true, nil
			}
		case "ECDSA_HASH160":
			stored, err := hex.DecodeString(strings.TrimSpace(k.PublicKey))
			if err != nil {
				return nil, false, fmt.Errorf("%w: ECDSA_HASH160 key %d carries a malformed digest", oracle.ErrBadResponse, k.KeyID)
			}
			if len(stored) == 20 && equalBytes(stored, digest[:]) {
				return k, true, nil
			}
		default:
			continue
		}
	}
	return nil, false, nil
}

// checkGrantedKey applies the on-chain trust rules to a classified session key:
// enabled, expiry present and beyond the guard window, AUTHENTICATION purpose,
// the requested security level, bounds equal to the requested binding, and a
// known non-exhausted budget. DIP rule 8 also requires budget remaining; apps
// MAY reject keys without a budget or expiry, and wallets must set both, so
// both are required here (fail closed).
func (f *ConnectFlow) checkGrantedKey(ctx core.Context, k *oracle.Key, ownerIDHex string, cfg Config, client *oracle.Client) error {
	network := cfg.Network
	if k.DisabledAt != nil {
		return fmt.Errorf("dash-connect: granted key %d is disabled", k.KeyID)
	}
	if k.ExpiresAt == nil {
		return errors.New("dash-connect: granted key carries no expiry (wallets must set one)")
	}
	if time.Now().Add(expiryGuard).UnixMilli() > int64(*k.ExpiresAt) {
		return fmt.Errorf("dash-connect: granted key %d expires within the guard window", k.KeyID)
	}
	if k.Purpose != "AUTHENTICATION" {
		return fmt.Errorf("dash-connect: granted key %d has purpose %q", k.KeyID, k.Purpose)
	}
	if k.SecurityLevel != cfg.Binding.Level {
		return fmt.Errorf("dash-connect: granted key %d level %q does not match the requested %q", k.KeyID, k.SecurityLevel, cfg.Binding.Level)
	}
	if k.TotalBudget == nil {
		return errors.New("dash-connect: granted key carries no budget (wallets must set one)")
	}
	if err := checkBounds(k.ContractBounds, cfg.Binding); err != nil {
		return err
	}
	budget, err := client.GetBudget(ctx, network, ownerIDHex, k.KeyID)
	if err != nil {
		return fmt.Errorf("dash-connect: fetch granted key budget: %w", err)
	}
	if budget.RemainingBudget == nil {
		return errors.New("dash-connect: granted key budget is unknown")
	}
	if *budget.RemainingBudget == 0 {
		return fmt.Errorf("dash-connect: granted key %d budget is exhausted", k.KeyID)
	}
	return nil
}

// checkBounds requires the key's contract bounds to equal the requested binding:
// same kind, same contract id, and no unbound keys (DIP: "no key is ... unbound").
func checkBounds(raw json.RawMessage, b BindingConfig) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("dash-connect: granted key is unbound")
	}
	var bounds struct {
		Type string `json:"$type"`
		ID   string `json:"id"`
	}
	if err := json.Unmarshal(raw, &bounds); err != nil {
		return fmt.Errorf("%w: granted key contract_bounds are malformed", oracle.ErrBadResponse)
	}
	if bounds.Type != b.Kind {
		return fmt.Errorf("dash-connect: granted key bound to %q, requested %q", bounds.Type, b.Kind)
	}
	if !strings.EqualFold(strings.TrimSpace(bounds.ID), strings.TrimSpace(b.ContractIDHex)) {
		return fmt.Errorf("dash-connect: granted key bound to a different contract")
	}
	return nil
}

// CompletionPayload delivers the verified completion state as the request's
// asserted identity — the shape dashboard dispatch decodes ({type, key,
// metadata}) — and discards the flow's pending state. Completion never invokes
// CleanupRequest; the flow cleans up here because it returned the terminal
// outcome itself. Core calls this exactly once per request.
func (f *ConnectFlow) CompletionPayload(ctx core.Context, id string) (json.RawMessage, error) {
	entry := f.store.get(id)
	if entry == nil || entry.verified == nil {
		return nil, fmt.Errorf("%w: no verified state for request %s", ErrStateGone, id)
	}
	cfg, _, err := f.runtime(ctx)
	if err != nil {
		return nil, fmt.Errorf("dash-connect: completion failed to resolve configuration: %w", err)
	}
	v := entry.verified
	payload, err := json.Marshal(connectPayload{
		Type: "dash", // account-key namespace, not the flow type
		Key:  v.ownerIDBase58,
		Metadata: keyMetadata{
			Network: cfg.Network,
			KeyID:   v.grantedKeyID,
			App:     cfg.AppPolicy,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("dash-connect: marshal completion payload: %w", err)
	}
	f.store.delete(id)
	return payload, nil
}

// CleanupRequest discards pending state when the framework ends a request
// without the flow's involvement (persistence failure after Create, expiry,
// cancellation). Best effort; nothing here can fail meaningfully.
func (f *ConnectFlow) CleanupRequest(_ core.Context, id string) error {
	f.store.delete(id)
	return nil
}

type connectPayload struct {
	Type     string      `json:"type"`
	Key      string      `json:"key"`
	Metadata keyMetadata `json:"metadata"`
}

// keyMetadata matches the dash key identity metadata schema (network, key_id,
// app) so dispatch's BindCredential canonicalizes it through the registered
// handler.
type keyMetadata struct {
	Network string `json:"network"`
	KeyID   uint32 `json:"key_id"`
	App     string `json:"app,omitempty"`
}

// toAuthBinding maps the config binding onto the codec's wire shape.
func (b BindingConfig) toAuthBinding() AuthBinding {
	var kind uint8
	switch b.Kind {
	case "documentType":
		kind = KindDocumentType
	case "contractGroup":
		kind = KindContractGroup
	default:
		kind = KindSingleContract
	}
	level := LevelHigh
	if b.Level == "CRITICAL" {
		level = LevelCritical
	}
	return AuthBinding{
		Kind:          kind,
		SecurityLevel: level,
		ContractID:    mustContract(b.ContractIDHex),
		TotalBudget:   b.TotalBudget,
		ExpiresAt:     b.ExpiresAtMs,
		Name:          b.Name,
	}
}

// connectionID derives the stable CONNECTION_ID for one app on one network.
//
// The DIP scopes wallet grant records by (identity, appId, CONNECTION_ID): a
// wallet MAY disable a previous grant's session keys for the same connection,
// and WITHOUT a CONNECTION_ID it SHOULD NOT disable anything — every sign-in
// would then pile up session keys on the user's identity and Connections-page
// entries. The derivation is deterministic from validated config (lowercase-hex
// app id + canonical network name) so every portal instance and restart agrees:
// a per-boot random id would break supersede across replicas. 16 bytes per DIP.
func connectionID(appIDHex, network string) []byte {
	sum := sha256.Sum256([]byte("dash-connect:v2|" + appIDHex + "|" + network))
	return sum[:16]
}

// mustContract decodes a validated 32-byte contract id; validation already ran
// at construction, so failure here is a programming error.
func mustContract(hexID string) []byte {
	raw, err := decodeContractHex(hexID)
	if err != nil {
		panic(fmt.Sprintf("dash-connect: contract id %q failed to decode: %v", hexID, err))
	}
	return raw
}

func docByteField(doc oracle.Document, field string) ([]byte, error) {
	v, ok := doc.Data[field]
	if !ok {
		return nil, fmt.Errorf("%w: document is missing %s", oracle.ErrBadResponse, field)
	}
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("%w: document field %s is not a string", oracle.ErrBadResponse, field)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: document field %s is not valid base64", oracle.ErrBadResponse, field)
	}
	return raw, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (f *ConnectFlow) logAudit(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil {
		return
	}
	logger := ctx.Logger()
	if logger == nil {
		return
	}
	logger.Info(msg, fields...)
}

func (f *ConnectFlow) logFailure(ctx core.Context, msg string, fields ...zap.Field) {
	if ctx == nil {
		return
	}
	logger := ctx.Logger()
	if logger == nil {
		return
	}
	logger.Error(msg, fields...)
}
