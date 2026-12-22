package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveValidMinimal(t *testing.T) {
	r, err := Config{OracleURL: "http://dash-oracle.internal:8080"}.Resolve()
	require.NoError(t, err)
	assert.Equal(t, "http://dash-oracle.internal:8080", r.OracleURL)
	assert.Equal(t, []string{"testnet"}, r.Networks, "unset networks default to testnet only")
	assert.Equal(t, 3*time.Minute, r.ChallengeTTL)
	assert.Empty(t, r.AppContracts)
}

func TestResolveAppliesExplicitValues(t *testing.T) {
	r, err := Config{
		OracleURL:    "https://oracle.example.internal",
		Networks:     "testnet, mainnet",
		ChallengeTTL: "4m",
		AppContracts: "pinner=f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd",
	}.Resolve()
	require.NoError(t, err)
	assert.Equal(t, []string{"testnet", "mainnet"}, r.Networks)
	assert.Equal(t, 4*time.Minute, r.ChallengeTTL)
	assert.Equal(t, map[string]string{"pinner": "f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd"}, r.AppContracts)
}

// TestResolveNeverOverridesSetValues pins the no-override rule: configured
// values pass through untouched; defaults only fill unset or empty settings.
func TestResolveNeverOverridesSetValues(t *testing.T) {
	r, err := Config{
		OracleURL:    "http://oracle.internal",
		Networks:     "mainnet",
		ChallengeTTL: "5m",
	}.Resolve()
	require.NoError(t, err)
	assert.Equal(t, []string{"mainnet"}, r.Networks, "configured allowlist is not replaced by the testnet default")
	assert.Equal(t, 5*time.Minute, r.ChallengeTTL)
}

func TestResolveRejectsBadOracleURL(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":         "",
		"whitespace":    "   ",
		"no scheme":     "dash-oracle.internal:8080",
		"wrong scheme":  "ftp://oracle.internal",
		"path prefix":   "http://oracle.internal/v1",
		"trailing path": "http://oracle.internal/oracle",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Config{OracleURL: raw}.Resolve()
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "oracle_url", "error must name the setting")
		})
	}
	// Root path is fine (oracle serves /v1/... at the root).
	_, err := Config{OracleURL: "http://oracle.internal/"}.Resolve()
	assert.NoError(t, err)
}

func TestResolveRejectsBadNetworks(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown":   "mainnet,banana",
		"duplicate": "testnet,testnet",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Config{OracleURL: "http://oracle.internal", Networks: raw}.Resolve()
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "networks")
		})
	}
}

func TestResolveRejectsBadTTL(t *testing.T) {
	for name, raw := range map[string]string{
		"unparseable": "soon",
		"too short":   "1m",
		"too long":    "10m",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Config{OracleURL: "http://oracle.internal", ChallengeTTL: raw}.Resolve()
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "challenge_ttl")
		})
	}
	_, err := Config{OracleURL: "http://oracle.internal", ChallengeTTL: "2m"}.Resolve()
	assert.NoError(t, err, "lower bound is inclusive")
	_, err = Config{OracleURL: "http://oracle.internal", ChallengeTTL: "5m"}.Resolve()
	assert.NoError(t, err, "upper bound is inclusive")
}

func TestResolveRejectsBadAppContracts(t *testing.T) {
	hexID := "f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd"
	for name, raw := range map[string]string{
		"malformed pair":               "pinner",
		"unknown app":                  "bogus=" + hexID,
		"siwd not allowed with bounds": "siwd=" + hexID,
		"uppercase hex":                "pinner=F6ACBDB7AC9026B3FA87A931E5EB143910516342F36A32107A5F34B678C57DCD",
		"non-hex id":                   "pinner=8tzz-not-hex",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Config{OracleURL: "http://oracle.internal", AppContracts: raw}.Resolve()
			assert.Error(t, err)
			assert.Contains(t, err.Error(), "app_contracts")
		})
	}
}

func TestValidateDelegatesToResolve(t *testing.T) {
	cfg := Config{OracleURL: ""}
	assert.Error(t, cfg.Validate(), "framework boot validation must fail closed on missing URL")

	cfg = Config{OracleURL: "http://oracle.internal"}
	assert.NoError(t, cfg.Validate())
}

func TestIsNetworkAllowed(t *testing.T) {
	r, err := Config{OracleURL: "http://oracle.internal", Networks: "testnet"}.Resolve()
	require.NoError(t, err)
	assert.True(t, r.IsNetworkAllowed("testnet"))
	assert.False(t, r.IsNetworkAllowed("mainnet"))
	assert.False(t, r.IsNetworkAllowed(""))
}

func TestParseAppContractsTrimsAndSkipsEmpties(t *testing.T) {
	hexID := "f6acbdb7ac9026b3fa87a931e5eb143910516342f36a32107a5f34b678c57dcd"
	got, err := parseAppContracts(" pinner=" + hexID + " , ,forge=" + hexID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"pinner": hexID, "forge": hexID}, got)
}

func TestResolveConnectDefaults(t *testing.T) {
	r, err := Config{OracleURL: "http://oracle.internal"}.Resolve()
	require.NoError(t, err)
	assert.Equal(t, ConnectConfig{
		AppLabel:      "Pinner",
		SecurityLevel: "HIGH",
		BindingKind:   "singleContract",
		Network:       "testnet", // first allowed network; unset means no override
	}, r.Connect, "connect settings default without failing boot")
	assert.Empty(t, r.Connect.AppID, "app id stays empty until configured; the flow fails closed per call")
}

func TestResolveConnectExplicit(t *testing.T) {
	r, err := Config{
		OracleURL:            "http://oracle.internal",
		Networks:             "mainnet, testnet",
		ConnectAppID:         strings.Repeat("a", 64),
		ConnectAppLabel:      "Pinner Test",
		ConnectContractID:    strings.Repeat("b", 64),
		ConnectSecurityLevel: "CRITICAL",
		ConnectBudget:        "500000000",
		ConnectBindingKind:   "contractGroup",
		ConnectCallbackURL:   "https://pinner.example.internal/done",
		ConnectNetwork:       "mainnet",
	}.Resolve()
	require.NoError(t, err)
	assert.Equal(t, ConnectConfig{
		AppID:         strings.Repeat("a", 64),
		AppLabel:      "Pinner Test",
		ContractID:    strings.Repeat("b", 64),
		SecurityLevel: "CRITICAL",
		Budget:        500000000,
		BindingKind:   "contractGroup",
		CallbackURL:   "https://pinner.example.internal/done",
		Network:       "mainnet",
	}, r.Connect)
}

func TestResolveRejectsBadConnectSettings(t *testing.T) {
	cases := map[string]struct {
		patch func(*Config)
		want  string
	}{
		"uppercase app id":      {func(c *Config) { c.ConnectAppID = strings.ToUpper(strings.Repeat("a", 64)) }, "connect_app_id"},
		"short app id":          {func(c *Config) { c.ConnectAppID = strings.Repeat("a", 63) }, "connect_app_id"},
		"uppercase contract":    {func(c *Config) { c.ConnectContractID = strings.ToUpper(strings.Repeat("b", 64)) }, "connect_contract_id"},
		"bad security level":    {func(c *Config) { c.ConnectSecurityLevel = "MEDIUM" }, "connect_security_level"},
		"bad binding kind":      {func(c *Config) { c.ConnectBindingKind = "multiContract" }, "connect_binding_kind"},
		"document without name": {func(c *Config) { c.ConnectBindingKind = "documentType" }, "connect_document_name"},
		"group without budget":  {func(c *Config) { c.ConnectBindingKind = "contractGroup" }, "connect_budget"},
		"bad budget":            {func(c *Config) { c.ConnectBudget = "abc" }, "connect_budget"},
		"negative budget":       {func(c *Config) { c.ConnectBudget = "-1" }, "connect_budget"},
		"callback not https":    {func(c *Config) { c.ConnectCallbackURL = "http://pinner.example.internal/done" }, "connect_callback_url"},
		"network not allowed":   {func(c *Config) { c.ConnectNetwork = "devnet" }, "connect_network"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := Config{OracleURL: "http://oracle.internal"}
			tc.patch(&c)
			_, err := c.Resolve()
			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.want, "error must name the setting")
		})
	}
}
