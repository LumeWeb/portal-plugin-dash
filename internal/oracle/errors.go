// Package oracle is a typed HTTP client for the Dash state oracle service
// (read-only, proof-enabled).
//
// DTO shapes mirror the frozen v1 oracle contract; when the contract changes,
// only dto.go and the fakes in tests should need updates. The client fails
// closed: unreachable or unproved data never yields a success result.
package oracle

import (
	"errors"
	"fmt"
)

// Domain errors mapped from oracle HTTP status + reason codes so callers
// branch on errors, not HTTP numbers. Every error is fail-closed.
var (
	// ErrOracleUnreachable covers network failures, timeouts, 503/504, and
	// an open circuit breaker. Retry later; never treat as valid.
	ErrOracleUnreachable = errors.New("oracle: verifier unreachable")

	// ErrIdentityNotFound is a 404 from identity/budget/name endpoints.
	ErrIdentityNotFound = errors.New("oracle: identity not found")

	// ErrKeyNotFound is a 404 from key endpoints (identity or key absent).
	ErrKeyNotFound = errors.New("oracle: key not found")

	// ErrNameNotFound is a 404 from the DPNS name endpoint (unregistered or
	// contested with no settled owner).
	ErrNameNotFound = errors.New("oracle: name not found")

	// ErrProofFailed is 422 proof_verification_failed: the platform answered
	// but its proof could not be verified. Distinct from unreachable.
	ErrProofFailed = errors.New("oracle: proof verification failed")

	// ErrInvalidRequest is 400 invalid_identifier / invalid_network.
	ErrInvalidRequest = errors.New("oracle: invalid request")

	// ErrOracleInternal is 500 internal_error.
	ErrOracleInternal = errors.New("oracle: verifier internal error")

	// ErrBadResponse is a 200 with an undecodable body or an unknown status.
	ErrBadResponse = errors.New("oracle: unexpected response")

	// ErrCircuitOpen wraps ErrOracleUnreachable while the breaker is open.
	ErrCircuitOpen = errors.New("oracle: circuit breaker open")
)

// reason codes from the verifier error contract (src/error.rs).
const (
	CodeInvalidIdentifier = "invalid_identifier"
	CodeInvalidNetwork    = "invalid_network"
	CodeNotFound          = "not_found"
	CodeUnreachable       = "platform_unreachable"
	CodeProofFailed       = "proof_verification_failed"
	CodeTimeout           = "request_timeout"
	CodeInternal          = "internal_error"
)

// mapStatus converts an HTTP status + parsed reason code into a domain error.
func mapStatus(status int, code string) error {
	switch status {
	case 400:
		return fmt.Errorf("%w: %s", ErrInvalidRequest, code)
	case 404:
		// Endpoint-specific sentinel is applied by the caller; this is the
		// generic fallback.
		return fmt.Errorf("%w: %s", ErrIdentityNotFound, code)
	case 422:
		if code == CodeProofFailed {
			return ErrProofFailed
		}
		// An empty or unknown code is a malformed envelope, not a proof verdict;
		// keep the two classes distinct for metrics and operator logs.
		return fmt.Errorf("%w: %s", ErrBadResponse, code)
	case 503, 504:
		return fmt.Errorf("%w: status %d (%s)", ErrOracleUnreachable, status, code)
	case 500:
		return fmt.Errorf("%w: %s", ErrOracleInternal, code)
	default:
		return fmt.Errorf("%w: status %d", ErrBadResponse, status)
	}
}

// isRetryable reports whether a failed attempt may be retried. Only
// transport-level unavailability qualifies; 4xx/5xx verdicts are final.
func isRetryable(status int) bool {
	return status == 503 || status == 504
}
