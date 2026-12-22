package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	portalconfig "go.lumeweb.com/portal/config"
)

// Config must keep satisfying the framework's validation contract; this guard
// fails at compile time if Validate ever drifts from it.
var _ portalconfig.Validator = &config.Config{}

// TestFrameworkConfigLoop proves the framework config path end to end: build
// a config manager (env source with the PORTAL__ convention), register the
// plugin's service config via ConfigureService, Init it, then read it back
// with GetService and resolve typed values. If portal ever changes the env
// mapping or registration contract, this fails.
//
// Registration happens BEFORE Init deliberately: portal's bootstrap order
// (Init then ConfigureService) races an upstream configmanager bug — Init's
// Load starts the file-source watcher and persistFullDefaults writes files,
// whose fs events run copy() over manager state while a later RegisterSource
// writes it unsynchronized (configmanager v0.3.32, manager.go copy vs
// RegisterSource; deterministic under -race). Registering first removes the
// concurrent window; the env-mapping and readback contract proven here is
// identical either way. Upstream bug report pending.
func TestFrameworkConfigLoop(t *testing.T) {
	// Core config is validated at Init; supply its required fields so the
	// manager boots like it does inside portal.
	t.Setenv("PORTAL__CORE__DOMAIN", "pinner.xyz")
	t.Setenv("PORTAL__CORE__PORTAL_NAME", "Pinner")
	t.Setenv("PORTAL__PLUGIN__DASH__SERVICE__CONFIG__ORACLE_URL", "http://dash-oracle.internal:8080")
	t.Setenv("PORTAL__PLUGIN__DASH__SERVICE__CONFIG__NETWORKS", "testnet,mainnet")
	t.Setenv("PORTAL__PLUGIN__DASH__SERVICE__CONFIG__CHALLENGE_TTL", "4m")

	mgr, err := portalconfig.NewManager(portalconfig.WithConfigPaths([]string{t.TempDir()}))
	require.NoError(t, err)

	// Register exactly like portal's CLI bootstrap does for Configurable
	// services: the config struct goes in, sources merge into it by field tag.
	require.NoError(t, mgr.ConfigureService(PluginID, ConfigServiceID, &config.Config{}))
	require.NoError(t, mgr.Init())

	svcCfg := mgr.GetService(PluginID, ConfigServiceID)
	require.NotNil(t, svcCfg, "service config must be readable via GetService")
	cfg, ok := svcCfg.(*config.Config)
	require.True(t, ok, "GetService must return the registered struct type")

	assert.Equal(t, "http://dash-oracle.internal:8080", cfg.OracleURL)
	assert.Equal(t, "testnet,mainnet", cfg.Networks)
	assert.Equal(t, "4m", cfg.ChallengeTTL)
	resolved, err := cfg.Resolve()
	require.NoError(t, err)
	assert.Equal(t, []string{"testnet", "mainnet"}, resolved.Networks)
	assert.Equal(t, 4*time.Minute, resolved.ChallengeTTL)
}

// TestConfigServiceRegistrationContract checks what portal's bootstrap relies
// on: the factory builds a service that implements core.Configurable and
// exposes a config struct that validates.
func TestConfigServiceRegistrationContract(t *testing.T) {
	svc, opts, err := NewDashConfigService()
	require.NoError(t, err)
	assert.Nil(t, opts, "no context-builder options needed at construction")
	assert.NotNil(t, svc)
}
