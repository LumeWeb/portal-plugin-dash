// Package service carries the dash plugin's framework-managed configuration.
//
// The plugin is handler-only (it contributes a core.KeyIdentityHandler and no
// HTTP surface), so portal has no API config section to register for it. This
// minimal service exists solely so portal's bootstrap can register the plugin's
// Configurable config struct with the config manager (commands.go:
// ConfigureService) — the same path sia/billing/quota use. It does nothing at
// runtime; handlers read the resolved config from the context per request.
package service

import (
	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
)

const (
	// PluginID is the stable plugin identifier registered with portal core.
	PluginID = "dash"

	// ConfigServiceID identifies the config-carrying service. The manager
	// strips the plugin-name prefix, so the config key section is
	// plugin.dash.service.config and env vars follow the PORTAL__ convention.
	ConfigServiceID = "dash.config"
)

var (
	_ core.Service      = (*dashConfigService)(nil)
	_ core.Configurable = (*dashConfigService)(nil)
)

// dashConfigService is a no-op component whose only job is exposing the
// plugin's config struct for framework registration.
type dashConfigService struct {
	core.BaseComponent
}

// ID returns the service identifier.
func (s *dashConfigService) ID() string { return ConfigServiceID }

// GetConfig implements core.Configurable: portal registers the returned struct
// with the config manager, which then merges env/file/etcd sources into it by
// field tag. Defaults come from config.Config.Defaults.
func (s *dashConfigService) GetConfig() (any, error) {
	return &config.Config{}, nil
}

// NewDashConfigService builds the config service. Context, logger, DB, and
// config manager are injected by portal's component wiring; nothing is needed
// at construction time.
func NewDashConfigService() (core.Service, []core.ContextBuilderOption, error) {
	return &dashConfigService{}, nil, nil
}
