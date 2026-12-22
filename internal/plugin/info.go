// Package plugin builds the portal PluginInfo for the dash handler-only
// plugin. It lives in internal so unit tests can construct the PluginInfo
// without triggering the root package's init() registration.
package plugin

import (
	"go.lumeweb.com/portal/build"
	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/authflow"
	"go.lumeweb.com/portal-plugin-dash/internal/keyidentity"
	"go.lumeweb.com/portal-plugin-dash/internal/service"
)

// GetPluginInfo builds the plugin registration. No configuration is needed at
// construction: the handler resolves config from the request context, and the
// minimal config service exposes the plugin's Config struct to portal's config
// manager for framework-native loading (env/file/etcd sources).
//
// This plugin carries no HTTP surface of its own: portal core owns the agnostic
// auth-request lifecycle routes, and browser-facing proof submission lives in
// whichever plugin owns the API surface (dashboard). The handler instance is
// shared by every registration so challenges, proofs, and policy checks run
// through one store. Two auth flows are registered: the challenge-based "dash"
// flow (proof of an existing key) and the App Connect "dash-connect" flow
// (out-of-band wallet approval granting fresh session keys).
func GetPluginInfo() core.PluginInfo {
	handler := keyidentity.New(nil)
	flow := keyidentity.NewDashFlow(handler)
	connectFlow := authflow.NewConnectFlowWithResolver(newConnectResolver())
	return core.PluginInfo{
		ID: service.PluginID,
		// build.GetInfo() returns a value but BuildInfo methods have pointer
		// receivers in portal v0.5.x; use the package-level BuildInfo instead.
		Version: build.Default,
		KeyIdentityHandlers: []core.KeyIdentityHandlerRegistration{
			{Type: keyidentity.KeyType, Handler: handler},
		},
		AuthFlows: []core.AuthFlowRegistration{
			{Type: keyidentity.KeyType, Flow: flow},
			{Type: authflow.FlowTypeConnect, Flow: connectFlow},
		},
		Services: func() ([]core.ServiceInfo, error) {
			return []core.ServiceInfo{
				{ID: service.ConfigServiceID, Factory: service.NewDashConfigService},
			}, nil
		},
		Metrics: handler.MetricCollectors(),
	}
}
