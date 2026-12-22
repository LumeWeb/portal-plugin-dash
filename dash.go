// Package dash registers the Dash Platform key identity plugin with the
// portal. It is a handler-only plugin: it contributes a "dash"
// core.KeyIdentityHandler (challenge/verify for DashPay wallet logins), and
// verifies against Dash Platform through the dash-state-oracle service.
// Business logic (challenge policy, account creation, sessions) stays in
// portal core / portal-plugin-dashboard.
//
// Configuration is framework-managed: a minimal config service exposes the
// plugin's Config struct to portal's config manager (env, file, etcd sources),
// and the handler resolves it per request — invalid configuration fails closed
// at first use, never silently.
package dash

import (
	"go.lumeweb.com/portal/core"

	"go.lumeweb.com/portal-plugin-dash/internal/plugin"
)

func init() {
	core.RegisterPlugin(plugin.GetPluginInfo())
}
