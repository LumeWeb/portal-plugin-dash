package oracle

import "github.com/prometheus/client_golang/prometheus"

// Metrics exposes oracle client counters for PluginInfo.Metrics. Kept
// deliberately small: per-endpoint outcome counts and circuit-open
// rejections. No identity/key values are ever labeled (fail-closed on PII).
type Metrics struct {
	Requests              *prometheus.CounterVec
	CircuitOpenRejections *prometheus.CounterVec
}

// NewMetrics builds unregistered collectors; the portal registers them via
// PluginInfo.Metrics.
func NewMetrics() *Metrics {
	return &Metrics{
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "portal_plugin_dash",
			Subsystem: "oracle",
			Name:      "requests_total",
			Help:      "Sidecar requests by endpoint and outcome.",
		}, []string{"endpoint", "result"}),
		CircuitOpenRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "portal_plugin_dash",
			Subsystem: "oracle",
			Name:      "circuit_open_rejections_total",
			Help:      "Requests rejected because the circuit breaker is open.",
		}, []string{"endpoint"}),
	}
}

// Collectors returns the collectors for PluginInfo.Metrics.
func (m *Metrics) Collectors() []prometheus.Collector {
	if m == nil {
		return nil
	}
	return []prometheus.Collector{m.Requests, m.CircuitOpenRejections}
}

// Outcome label constants.
const (
	ResultOK           = "ok"
	ResultNotFound     = "not_found"
	ResultProofFailed  = "proof_failed"
	ResultUnreachable  = "unreachable"
	ResultInvalid      = "invalid"
	ResultInternal     = "internal"
	ResultBadResponse  = "bad_response"
	ResultTransportErr = "transport_error"
)

func (m *Metrics) record(endpoint, result string) {
	if m != nil {
		m.Requests.WithLabelValues(endpoint, result).Inc()
	}
}
