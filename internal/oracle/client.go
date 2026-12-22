package oracle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Defaults tuned for an internal-network oracle: short timeout, bounded
// retries with small backoff, and a circuit breaker so a dead verifier
// fails fast instead of queueing login attempts.
const (
	DefaultTimeout         = 15 * time.Second
	defaultMaxRetries      = 2
	defaultRetryDelay      = 200 * time.Millisecond
	defaultBreakerTrips    = 5 // consecutive unreachable-class failures
	defaultBreakerCooldown = 30 * time.Second
	maxResponseBodyBytes   = 1 << 20
)

// Client is a typed, fail-closed client for the dash-identity-verifier.
// It never caches identity/key responses: every method call performs a
// fresh HTTP request (enforced by tests), matching the plugin-side rule
// "re-check key state on every login".
type Client struct {
	baseURL         string
	http            *http.Client
	maxRetries      int
	retryDelay      time.Duration
	breakerTrips    int
	breakerCooldown time.Duration
	metrics         *Metrics

	mu               sync.Mutex
	consecutiveFails int
	breakerOpenUntil time.Time
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient replaces the underlying HTTP client (tests use short timeouts).
func WithHTTPClient(c *http.Client) Option { return func(cl *Client) { cl.http = c } }

// WithRetries sets the bounded retry count for unreachable-class failures.
func WithRetries(n int) Option { return func(cl *Client) { cl.maxRetries = n } }

// WithRetryDelay sets the base backoff delay between retries.
func WithRetryDelay(d time.Duration) Option { return func(cl *Client) { cl.retryDelay = d } }

// WithBreaker sets consecutive-failure trip count and cooldown duration.
func WithBreaker(trips int, cooldown time.Duration) Option {
	return func(cl *Client) { cl.breakerTrips = trips; cl.breakerCooldown = cooldown }
}

// WithMetrics attaches metrics collection (nil-safe).
func WithMetrics(m *Metrics) Option { return func(cl *Client) { cl.metrics = m } }

// New validates the base URL and builds a Client. Invalid URLs fail closed.
func New(baseURL string, opts ...Option) (*Client, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("oracle: base URL is required")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("oracle: invalid base URL %q", baseURL)
	}
	c := &Client{
		// Requests concatenate baseURL + "/v1/..."; a trailing slash here would
		// yield "//v1/...". Config validation rejects path prefixes, but a bare
		// trailing slash is legal there, so normalize defensively.
		baseURL:         strings.TrimSuffix(baseURL, "/"),
		http:            &http.Client{Timeout: DefaultTimeout},
		maxRetries:      defaultMaxRetries,
		retryDelay:      defaultRetryDelay,
		breakerTrips:    defaultBreakerTrips,
		breakerCooldown: defaultBreakerCooldown,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// Metrics returns the attached metrics collector set (nil if none).
func (c *Client) Metrics() *Metrics { return c.metrics }

// GetIdentity fetches an identity fresh from the platform.
func (c *Client) GetIdentity(ctx context.Context, network, identityID string) (Identity, error) {
	var out Identity
	err := c.doGET(ctx, "identity", "/v1/identities/"+url.PathEscape(identityID), network, ErrIdentityNotFound, &out)
	return out, err
}

// GetKey fetches one public key of an identity fresh from the platform.
func (c *Client) GetKey(ctx context.Context, network, identityID string, keyID uint32) (Key, error) {
	var out Key
	path := fmt.Sprintf("/v1/identities/%s/keys/%d", url.PathEscape(identityID), keyID)
	err := c.doGET(ctx, "key", path, network, ErrKeyNotFound, &out)
	return out, err
}

// ListKeys fetches every public key of an identity fresh from the platform.
// The listing is complete and ordered by ascending key id; disabled keys are
// included (callers apply policy).
func (c *Client) ListKeys(ctx context.Context, network, identityID string) (KeysResult, error) {
	var out KeysResult
	err := c.doGET(ctx, "keys", "/v1/identities/"+url.PathEscape(identityID)+"/keys", network, ErrIdentityNotFound, &out)
	return out, err
}

// GetBudget fetches the remaining signing budget for one key. A 404 here
// means the key is absent (the identity itself exists), so the endpoint's
// sentinel is ErrKeyNotFound.
func (c *Client) GetBudget(ctx context.Context, network, identityID string, keyID uint32) (Budget, error) {
	var out Budget
	path := fmt.Sprintf("/v1/identities/%s/keys/%d/budget", url.PathEscape(identityID), keyID)
	err := c.doGET(ctx, "budget", path, network, ErrKeyNotFound, &out)
	return out, err
}

// GetName resolves a DPNS name to its owner identity.
func (c *Client) GetName(ctx context.Context, network, name string) (Name, error) {
	var out Name
	err := c.doGET(ctx, "name", "/v1/names/"+url.PathEscape(name), network, ErrNameNotFound, &out)
	return out, err
}

// doGET performs one logical GET with bounded retries on unreachable-class
// failures and circuit-breaker gating. notFound selects the endpoint-specific
// 404 sentinel. out receives the decoded 200 body (may be nil to ignore).
func (c *Client) doGET(ctx context.Context, endpoint, path, network string, notFound error, out any) error {
	if err := c.breakerCheck(endpoint); err != nil {
		return err
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * c.retryDelay):
			}
		}

		reqURL := c.baseURL + path
		if network != "" {
			sep := "?"
			if strings.Contains(reqURL, "?") {
				sep = "&"
			}
			reqURL += sep + "network=" + url.QueryEscape(network)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBadResponse, err)
		}

		resp, err := c.http.Do(req)
		if err != nil {
			// Transport failure or client timeout: unreachable-class.
			c.recordFailure()
			c.metrics.record(endpoint, ResultTransportErr)
			lastErr = fmt.Errorf("%w: %v", ErrOracleUnreachable, err)
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		resp.Body.Close()
		if readErr != nil {
			c.recordFailure()
			c.metrics.record(endpoint, ResultTransportErr)
			lastErr = fmt.Errorf("%w: reading body: %v", ErrOracleUnreachable, readErr)
			continue
		}

		if resp.StatusCode == http.StatusOK {
			if out != nil {
				if err := json.Unmarshal(body, out); err != nil {
					c.metrics.record(endpoint, ResultBadResponse)
					return fmt.Errorf("%w: decoding %s response: %v", ErrBadResponse, endpoint, err)
				}
			}
			c.recordSuccess()
			c.metrics.record(endpoint, ResultOK)
			return nil
		}

		code := parseErrorCode(body)
		if isRetryable(resp.StatusCode) {
			c.recordFailure()
			c.metrics.record(endpoint, ResultUnreachable)
			lastErr = fmt.Errorf("%w: status %d (%s)", ErrOracleUnreachable, resp.StatusCode, code)
			continue
		}

		// Final verdict: map to a domain error. 404 uses the endpoint sentinel.
		var mapped error
		if resp.StatusCode == http.StatusNotFound {
			mapped = fmt.Errorf("%w (%s)", notFound, code)
			c.metrics.record(endpoint, ResultNotFound)
		} else {
			mapped = mapStatus(resp.StatusCode, code)
			switch {
			case errorsIs(mapped, ErrProofFailed):
				c.metrics.record(endpoint, ResultProofFailed)
			case errorsIs(mapped, ErrInvalidRequest):
				c.metrics.record(endpoint, ResultInvalid)
			case errorsIs(mapped, ErrOracleInternal):
				c.metrics.record(endpoint, ResultInternal)
			default:
				c.metrics.record(endpoint, ResultBadResponse)
			}
		}
		return mapped
	}
	return lastErr
}

// parseErrorCode extracts the stable reason code from an error envelope.
func parseErrorCode(body []byte) string {
	var env errorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return ""
	}
	return env.Error.Code
}

func errorsIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		unwrapped := unwrapOne(err)
		if unwrapped == err {
			break
		}
		err = unwrapped
	}
	return false
}

func unwrapOne(err error) error {
	type unwrapper interface{ Unwrap() error }
	if u, ok := err.(unwrapper); ok {
		return u.Unwrap()
	}
	return nil
}

// breakerCheck returns ErrCircuitOpen (wrapped as unreachable) while the
// breaker is open. Once the cooldown expires the counter resets (half-open:
// the next request is allowed through).
func (c *Client) breakerCheck(endpoint string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.breakerOpenUntil.IsZero() {
		return nil
	}
	if time.Now().Before(c.breakerOpenUntil) {
		if c.metrics != nil {
			c.metrics.CircuitOpenRejections.WithLabelValues(endpoint).Inc()
		}
		return fmt.Errorf("%w: %w", ErrOracleUnreachable, ErrCircuitOpen)
	}
	// Cooldown elapsed: half-open. Reset counters and allow the request.
	c.breakerOpenUntil = time.Time{}
	c.consecutiveFails = 0
	return nil
}

// recordFailure counts one unreachable-class failure and trips the breaker.
// Verdict failures (4xx) never trip it — a rejected proof is not an outage.
func (c *Client) recordFailure() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveFails++
	if c.breakerTrips > 0 && c.consecutiveFails >= c.breakerTrips {
		c.breakerOpenUntil = time.Now().Add(c.breakerCooldown)
	}
}

// recordSuccess clears the consecutive-failure counter.
func (c *Client) recordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveFails = 0
	c.breakerOpenUntil = time.Time{}
}

// BreakerOpen reports whether the breaker is currently open (for tests and
// operator dashboards).
func (c *Client) BreakerOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.breakerOpenUntil.IsZero() && time.Now().Before(c.breakerOpenUntil)
}
