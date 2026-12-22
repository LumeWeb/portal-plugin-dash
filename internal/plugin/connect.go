package plugin

import (
	"fmt"
	"sync"

	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/authflow"
	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/oracle"
	"go.lumeweb.com/portal-plugin-dash/internal/service"
)

// connectResolver supplies the dash-connect flow with per-call configuration
// and a memoized oracle client, mirroring the handler's resolve-per-request
// pattern: portal registers plugin service configs after plugin init, so
// nothing can be read at registration time. Every failure is closed — the
// flow reports an error instead of guessing.
type connectResolver struct {
	mu     sync.Mutex
	url    string
	client *oracle.Client
}

func newConnectResolver() *connectResolver { return &connectResolver{} }

// Resolve reads the plugin's framework config, validates it, maps the connect
// settings onto the flow's Config, and returns a memoized oracle client keyed
// by URL (rebuilt only when the URL changes).
func (r *connectResolver) Resolve(ctx core.Context) (authflow.Config, *oracle.Client, error) {
	if ctx == nil || ctx.Config() == nil {
		return authflow.Config{}, nil, fmt.Errorf("dash-connect: config manager unavailable")
	}
	svcCfg := ctx.Config().GetService(service.PluginID, service.ConfigServiceID)
	if svcCfg == nil {
		return authflow.Config{}, nil, fmt.Errorf("dash-connect: plugin config not registered (service %s)", service.ConfigServiceID)
	}
	cfg, ok := svcCfg.(*config.Config)
	if !ok {
		return authflow.Config{}, nil, fmt.Errorf("dash-connect: plugin config has unexpected type %T", svcCfg)
	}
	resolved, err := cfg.Resolve()
	if err != nil {
		return authflow.Config{}, nil, err
	}
	// The connect settings are optional at boot (challenge-only deploys must
	// start), but the flow cannot serve a request without them: fail closed
	// with an operator-actionable message instead of guessing values.
	if resolved.Connect.AppID == "" || resolved.Connect.ContractID == "" {
		return authflow.Config{}, nil, fmt.Errorf(
			"dash-connect: connect_app_id and connect_contract_id must be configured to use the dash-connect flow")
	}
	client, err := r.ensureClient(resolved.OracleURL)
	if err != nil {
		return authflow.Config{}, nil, err
	}
	flowCfg := authflow.Config{
		Network:  resolved.Connect.Network,
		AppLabel: resolved.Connect.AppLabel,
		AppIDHex: resolved.Connect.AppID,
		// This plugin is Pinner's SSO plugin; the metadata app policy labels
		// stored keys as pinner so §7 rule 9 bounds checks (when app_contracts
		// configures it) apply consistently with the binding target.
		AppPolicy:   config.AppPinner,
		CallbackURL: resolved.Connect.CallbackURL,
		Binding: authflow.BindingConfig{
			Kind:          resolved.Connect.BindingKind,
			ContractIDHex: resolved.Connect.ContractID,
			Level:         resolved.Connect.SecurityLevel,
			TotalBudget:   resolved.Connect.Budget,
			Name:          resolved.Connect.DocumentName,
		},
	}
	return flowCfg, client, nil
}

// ensureClient returns the oracle client for url, rebuilding it only when the
// URL changes. A failed build errors, so calls fail closed.
func (r *connectResolver) ensureClient(url string) (*oracle.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != nil && r.url == url {
		return r.client, nil
	}
	client, err := oracle.New(url)
	if err != nil {
		return nil, fmt.Errorf("dash-connect: build oracle client: %w", err)
	}
	r.url = url
	r.client = client
	return client, nil
}
