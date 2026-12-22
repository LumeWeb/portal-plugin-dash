package plugin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.lumeweb.com/portal-plugin-dash/internal/config"
	"go.lumeweb.com/portal-plugin-dash/internal/service"
	"go.lumeweb.com/portal/core"
)

func TestGetPluginInfoBuildsDashHandler(t *testing.T) {
	info := GetPluginInfo()
	assert.Equal(t, service.PluginID, info.ID)
	require.Len(t, info.KeyIdentityHandlers, 1)
	assert.Equal(t, "dash", info.KeyIdentityHandlers[0].Type)
	assert.NotNil(t, info.KeyIdentityHandlers[0].Handler)
	assert.NotEmpty(t, info.Metrics, "oracle metrics must be exposed for PluginInfo.Metrics")

	require.Len(t, info.AuthFlows, 2, "dash must declare the challenge flow and the App Connect flow")
	assert.Equal(t, "dash", info.AuthFlows[0].Type)
	assert.NotNil(t, info.AuthFlows[0].Flow)
	assert.Equal(t, "dash-connect", info.AuthFlows[1].Type)
	assert.NotNil(t, info.AuthFlows[1].Flow)

	require.NotNil(t, info.Services, "config-carrying service must be registered for framework config loading")
	svcs, err := info.Services()
	require.NoError(t, err)
	require.Len(t, svcs, 1)
	assert.Equal(t, service.ConfigServiceID, svcs[0].ID)
}

// TestDashConfigServiceExposesValidatingConfig checks the registration
// contract portal's bootstrap relies on: the service implements
// core.Configurable and its config struct fails framework validation when
// the oracle URL is missing.
func TestDashConfigServiceExposesValidatingConfig(t *testing.T) {
	svc, _, err := service.NewDashConfigService()
	require.NoError(t, err)

	configurable, ok := svc.(core.Configurable)
	require.True(t, ok, "portal bootstrap registers plugin config via core.Configurable")

	cfgAny, err := configurable.GetConfig()
	require.NoError(t, err)
	cfg, ok := cfgAny.(*config.Config)
	require.True(t, ok)
	assert.Error(t, cfg.Validate(), "empty oracle URL must fail framework validation")
}

func TestDashHandlerRegistersInCoreRegistry(t *testing.T) {
	info := GetPluginInfo()

	core.RegisterPlugin(info)
	t.Cleanup(func() {
		_ = core.UnregisterPlugin("dash")
		core.ResetKeyIdentities()
	})

	core.RegisterKeyIdentityHandlersFromPlugins()

	assert.Contains(t, core.ListKeyIdentityTypes(), "dash",
		"dash must appear in the key identity type registry after plugin boot")

	h, ok := core.GetKeyIdentityHandler("dash")
	require.True(t, ok)
	assert.NotNil(t, h)
}

// TestDashAuthFlowRegistersInCoreRegistry checks the registration contract
// portal's bootstrap relies on: the flow declared in PluginInfo.AuthFlows is
// reachable through core.GetAuthFlow after RegisterAuthFlowsFromPlugins, so
// consumer plugins can resolve it agnostically without importing this plugin.
func TestDashAuthFlowRegistersInCoreRegistry(t *testing.T) {
	info := GetPluginInfo()

	core.RegisterPlugin(info)
	t.Cleanup(func() {
		_ = core.UnregisterPlugin("dash")
		core.ResetKeyIdentities()
		core.ResetAuthFlows()
	})

	core.RegisterAuthFlowsFromPlugins()

	assert.Contains(t, core.ListAuthFlowTypes(), "dash",
		"dash must appear in the auth flow type registry after plugin boot")

	flow, ok := core.GetAuthFlow("dash")
	require.True(t, ok, "dash AuthFlow must be retrievable via core.GetAuthFlow")
	assert.NotNil(t, flow)
	assert.Equal(t, "dash", flow.Type())

	connectFlow, ok := core.GetAuthFlow("dash-connect")
	require.True(t, ok, "dash-connect AuthFlow must be retrievable via core.GetAuthFlow")
	assert.NotNil(t, connectFlow)
	assert.Equal(t, "dash-connect", connectFlow.Type())
}
