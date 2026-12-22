package keyidentity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.lumeweb.com/portal/core"
	"go.uber.org/zap"
)

// DashOutcomeVerified is the terminal outcome a dash auth request reports to
// portal core once its wallet signature has been verified. Core treats outcome
// strings opaquely; dispatch acts on the request's asserted identity.
const DashOutcomeVerified = "verified"

var (
	// ErrProofKeyMismatch is returned when a submitted proof verifies for its
	// own key but that key is not the identity the auth request asserts at
	// Create. Without this binding, any valid proof could complete any pending
	// request — a holder of one key could finish a sign-in asserting another
	// identity (account takeover).
	ErrProofKeyMismatch = errors.New("dash: proof key does not match asserted identity")

	// ErrRequestNotPending is returned when no live binding exists for the
	// request id: it was never created through this flow, its binding expired,
	// or it was cleaned up. Fail closed.
	ErrRequestNotPending = errors.New("dash: no pending binding for this auth request")
)

// defaultChallengeTTL bounds the request lifetime when config cannot be
// resolved at create time (IssueChallenge will fail closed in that case too).
const defaultChallengeTTL = 3 * time.Minute

// DashFlow implements core.AuthFlow for Dash Platform key identities. It
// delegates challenge issuance and proof verification to Handler — the same
// code path the dashboard's verify route uses — so the §7 policy rules, oracle
// checks, and fail-closed behavior are identical across both surfaces.
//
// Lifecycle: portal core creates a request (Create issues a wallet challenge
// and binds the request to its asserted identity), the client signs the
// challenge and submits it to the plugin's proof route (IngestProof verifies
// it against the oracle, requires it to be for the bound identity, and records
// the result), and core's poll loop calls Poll, which reports completion
// exactly once. Any
// verification failure or unreachable oracle leaves nothing recorded, so such
// requests can never complete.
type DashFlow struct {
	handler  *Handler
	proofs   *verifiedProofStore
	bindings *requestBindings
}

var _ core.AuthFlow = (*DashFlow)(nil)
var _ core.AuthFlowRequestCleanup = (*DashFlow)(nil)

// NewDashFlow builds the dash AuthFlow over an existing handler. The handler
// must be the same instance served by the proof API so issued challenges and
// submitted proofs share one store.
func NewDashFlow(handler *Handler) *DashFlow {
	return &DashFlow{
		handler:  handler,
		proofs:   newVerifiedProofStore(verifiedProofTTL, maxVerifiedProofs),
		bindings: newRequestBindings(maxVerifiedProofs),
	}
}

// Type is the auth request type this flow serves ("dash").
func (f *DashFlow) Type() string { return KeyType }

// Create validates the asserted identity, issues a wallet challenge, and
// binds the request to that identity so only a proof of it can complete the
// request (see IngestProof). The returned presentation is the challenge
// payload ({nonce, message}) the client must sign; the request expires with
// the challenge TTL so a late proof can never outlive its challenge. Fails
// closed when config, the asserted identity, or the framework-injected
// request id is missing — nothing is issued in that case.
func (f *DashFlow) Create(ctx core.Context, opts map[string]any) (json.RawMessage, time.Time, error) {
	idType, key, metadata, err := parseAssertedIdentity(opts)
	if err != nil {
		return nil, time.Time{}, err
	}
	if idType != KeyType {
		f.handler.logVerifyFailure(ctx, "auth request create: asserted identity type mismatch",
			zap.String("got", idType))
		return nil, time.Time{}, fmt.Errorf("dash: asserted identity type %q is not %q", idType, KeyType)
	}

	requestID, ok := opts[core.AuthOptRequestID].(string)
	if !ok || strings.TrimSpace(requestID) == "" {
		return nil, time.Time{}, fmt.Errorf("dash: framework did not inject %s", core.AuthOptRequestID)
	}

	ttl := defaultChallengeTTL
	if rt, err := f.handler.runtime(ctx); err == nil && rt.resolved.ChallengeTTL > 0 {
		ttl = rt.resolved.ChallengeTTL
	}

	presentation, err := f.handler.IssueChallenge(ctx, key, metadata)
	if err != nil {
		return nil, time.Time{}, err
	}
	// Bind the request to its asserted key. IssueChallenge normalized the same
	// key, so this canonical form is stable; the binding is what makes a valid
	// proof of an unrelated key useless for completing this request.
	normKey, err := f.handler.NormalizeKey(key)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !f.bindings.set(requestID, normKey, ttl) {
		return nil, time.Time{}, errors.New("dash: request binding store is full, retry later")
	}
	f.handler.logAudit(ctx, "dash auth request created", zap.String("identity_id", key))
	return presentation, time.Now().Add(ttl), nil
}

// Poll reports completion exactly once: the first poll after a verified proof
// returns DashOutcomeVerified and consumes the record; every other poll
// returns "" (pending). An unreachable oracle or failed verification never
// records anything, so such requests cannot complete.
func (f *DashFlow) Poll(_ core.Context, requestID string) (string, error) {
	if f.proofs.take(requestID) {
		return DashOutcomeVerified, nil
	}
	return "", nil
}

// TerminalOutcomes lists the outcomes this flow can report.
func (f *DashFlow) TerminalOutcomes() []string { return []string{DashOutcomeVerified} }

// IngestProof verifies a submitted wallet signature for an auth request and
// records the verified result so the next poll completes it. The submitted key
// must be the identity the request asserts at Create (ErrProofKeyMismatch
// otherwise) — checked before any oracle work, so a proof of an unrelated key
// is rejected without consuming challenges or querying the oracle. Verification
// itself is delegated to Handler.VerifyProof: challenge binding, key/policy
// rules, and oracle lookup all run exactly as they do for the dashboard verify
// route. Any error leaves nothing recorded (fail closed); replay is impossible
// because the nonce inside the challenge message is single-use.
func (f *DashFlow) IngestProof(ctx core.Context, requestID string, key string, metadata json.RawMessage, proof []byte) error {
	if strings.TrimSpace(requestID) == "" {
		return errors.New("dash: missing auth request id")
	}
	expected, ok := f.bindings.peek(requestID)
	if !ok {
		f.handler.logVerifyFailure(ctx, "dash auth request proof for unknown or expired request",
			zap.String("request_id", requestID))
		return ErrRequestNotPending
	}
	normKey, err := f.handler.NormalizeKey(key)
	if err != nil {
		f.handler.logVerifyFailure(ctx, "dash auth request proof key invalid",
			zap.String("request_id", requestID), zap.Error(err))
		return err
	}
	if normKey != expected {
		// The proof is valid for a different identity than this request asserts.
		// This is the account-takeover guard: possession of some key proves only
		// possession of that key, never the asserted identity.
		f.handler.logVerifyFailure(ctx, "dash auth request proof key does not match asserted identity",
			zap.String("request_id", requestID), zap.String("identity_id", key))
		return ErrProofKeyMismatch
	}
	if err := f.handler.VerifyProof(ctx, key, metadata, proof); err != nil {
		f.handler.logVerifyFailure(ctx, "dash auth request proof rejected",
			zap.String("request_id", requestID), zap.Error(err))
		return err
	}
	if !f.proofs.record(requestID) {
		f.handler.logVerifyFailure(ctx, "dash verified proof store full",
			zap.String("request_id", requestID))
		return errors.New("dash: verified proof store is full, retry later")
	}
	f.bindings.take(requestID)
	f.handler.logAudit(ctx, "dash auth request proof verified",
		zap.String("request_id", requestID), zap.String("identity_id", key))
	return nil
}

// CleanupRequest implements core.AuthFlowRequestCleanup: when the framework
// ends a request without completion (expiry, cancellation, persistence
// failure) the binding is dropped so no proof can ever bind to it later.
// Completion never invokes cleanup; the flow consumes its own binding there.
func (f *DashFlow) CleanupRequest(_ core.Context, requestID string) error {
	f.bindings.take(requestID)
	return nil
}

// parseAssertedIdentity extracts the asserted identity from the create
// options. The value arrives as whatever JSON produced (map, struct, or raw
// message); re-encoding keeps parsing uniform.
func parseAssertedIdentity(opts map[string]any) (idType string, key string, metadata json.RawMessage, err error) {
	raw, ok := opts[core.AuthOptAssertedIdentity]
	if !ok {
		return "", "", nil, errors.New("dash: asserted identity is required")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return "", "", nil, fmt.Errorf("dash: asserted identity is not encodable: %w", err)
	}
	var a struct {
		Type     string          `json:"type"`
		Key      string          `json:"key"`
		Metadata json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return "", "", nil, fmt.Errorf("dash: asserted identity is malformed: %w", err)
	}
	if strings.TrimSpace(a.Key) == "" {
		return "", "", nil, errors.New("dash: asserted identity key is required")
	}
	return a.Type, a.Key, a.Metadata, nil
}
