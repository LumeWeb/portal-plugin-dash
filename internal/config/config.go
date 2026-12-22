// Package config holds the dash plugin configuration struct for portal's
// config manager. The framework owns loading — env (PORTAL__ convention),
// file, and etcd sources all feed the registered service config section —
// while this package owns only validation and typed resolution: Resolve()
// turns the raw strings into the values the handler uses, applies defaults
// for unset settings, and fails closed on anything that must never reach a
// login attempt.
package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	portalconfig "go.lumeweb.com/portal/config"
)

// Config satisfies the framework's service-config contract (ServiceConfig
// requires Defaults) and its boot-validation contract.
var (
	_ portalconfig.Defaults  = Config{}
	_ portalconfig.Validator = Config{}
)

// Defaults is the framework's defaults mechanism: the config manager seeds
// these into the default source, which operator-set values (env, file, etcd)
// override. Keys are Go field names; the manager maps them to the struct's
// config tags. Note: because portal registers plugin service configs after
// the default source has loaded, delivered values can still be empty at read
// time — Resolve gap-fills unset settings from these same constants (one
// source of truth), and never overrides a configured value.
func (Config) Defaults() map[string]any {
	return map[string]any{
		"OracleURL":    "",
		"Networks":     defaultNetworks,
		"ChallengeTTL": defaultChallengeTTLS,
		"AppContracts": "",

		"ConnectAppID":         "",
		"ConnectAppLabel":      defaultConnectAppLabel,
		"ConnectContractID":    "",
		"ConnectSecurityLevel": defaultConnectSecurityLevel,
		"ConnectBudget":        "0",
		"ConnectBindingKind":   defaultConnectBindingKind,
		"ConnectDocumentName":  "",
		"ConnectCallbackURL":   "",
		"ConnectNetwork":       "",
	}
}

// Known app policies selecting key bounds rules (§7 rule 9, §8 allowlists).
// "siwd" means no contract bounds.
const (
	AppForge    = "forge"
	AppDashsite = "dashsite"
	AppPinner   = "pinner"
	AppSIWD     = "siwd"
)

const (
	// defaultNetworks applies when the networks setting is unset: testnet
	// only, so a misconfigured deploy cannot accidentally verify against
	// mainnet.
	defaultNetworks        = "testnet"
	defaultChallengeTTLS   = "3m"
	minChallengeTTL        = 2 * time.Minute
	maxChallengeTTL        = 5 * time.Minute
	validNetworks          = "mainnet, testnet"
	networksAllowedMainnet = "mainnet"
	networksAllowedTestnet = "testnet"

	// Connect flow defaults. The connect settings are optional at boot (a
	// challenge-only deploy must still start); the dash-connect auth flow
	// fails closed per call when they are missing or inconsistent.
	defaultConnectAppLabel      = "Pinner"
	defaultConnectSecurityLevel = "HIGH"
	defaultConnectBindingKind   = "singleContract"
)

// Config is the framework-managed dash plugin configuration. Portal's config
// manager owns loading and delivery (env under the PORTAL__ convention, file,
// etcd sources merge into this struct via its field tags). Raw strings only —
// use Resolve for validated, typed values. Resolve fills unset or empty
// settings with defaults and never overrides a configured value.
type Config struct {
	// OracleURL is the base URL of the dash-state-oracle service (internal
	// network only; no path prefix — the oracle serves /v1/... at the root).
	OracleURL string `config:"oracle_url"`

	// Networks is a comma-separated allowlist of networks accepted in
	// metadata and passed to the oracle. Unset means testnet only.
	Networks string `config:"networks"`

	// ChallengeTTL is the challenge lifetime as a duration string, bounded
	// to [2m, 5m]. Unset means 3m.
	ChallengeTTL string `config:"challenge_ttl"`

	// AppContracts holds "app=<contract-id>" pairs for §7 rule 9 bounds
	// checks (forge/dashsite/pinner; siwd has no bounds). Ids must be
	// lowercase hex — the oracle normalizes all ids to hex. Unset skips
	// rule 9.
	AppContracts string `config:"app_contracts"`

	// --- dash-connect (App Connect v2 sign-in flow) settings ---------------
	// All optional at boot; the connect flow refuses calls when required
	// ones are missing. Ids are raw lowercase-hex contract ids.

	// ConnectAppID is the app's 32-byte contract id (lowercase hex, 64 chars).
	ConnectAppID string `config:"connect_app_id"`

	// ConnectAppLabel is the unverified app name shown to the wallet.
	ConnectAppLabel string `config:"connect_app_label"`

	// ConnectContractID is the binding target contract id (lowercase hex).
	ConnectContractID string `config:"connect_contract_id"`

	// ConnectSecurityLevel is "HIGH" or "CRITICAL"; granted session keys
	// must carry exactly this level.
	ConnectSecurityLevel string `config:"connect_security_level"`

	// ConnectBudget is the proposed lifetime budget in credits (decimal).
	// A contractGroup binding requires a non-zero value.
	ConnectBudget string `config:"connect_budget"`

	// ConnectBindingKind is "singleContract", "documentType", or
	// "contractGroup".
	ConnectBindingKind string `config:"connect_binding_kind"`

	// ConnectDocumentName is required only for documentType bindings.
	ConnectDocumentName string `config:"connect_document_name"`

	// ConnectCallbackURL, when set, must be an https URL carried in the
	// carrier as an advisory nudge only.
	ConnectCallbackURL string `config:"connect_callback_url"`

	// ConnectNetwork overrides the network the connect flow serves; it must
	// be in the networks allowlist. Unset means the first allowed network.
	ConnectNetwork string `config:"connect_network"`
}

// Validate implements config.Validator so boot-time config validation fails
// closed with the same rules the handler enforces at first use.
func (c Config) Validate() error {
	_, err := c.Resolve()
	return err
}

// Resolved is the typed, validated configuration the handler consumes.
type Resolved struct {
	OracleURL    string
	Networks     []string
	ChallengeTTL time.Duration
	// AppContracts maps app policy names to expected contract ids; an absent
	// app means rule 9 does not apply.
	AppContracts map[string]string
	// Connect carries the dash-connect flow settings, already defaulted and
	// cross-checked (e.g. documentType requires a name, contractGroup
	// requires a budget). Network is always set to an allowed network.
	Connect ConnectConfig
}

// ConnectConfig is the resolved dash-connect flow configuration.
type ConnectConfig struct {
	AppID         string
	AppLabel      string
	ContractID    string
	SecurityLevel string
	Budget        uint64
	BindingKind   string
	DocumentName  string
	CallbackURL   string
	Network       string
}

// IsNetworkAllowed reports whether network is in the allowlist.
func (r *Resolved) IsNetworkAllowed(network string) bool {
	for _, n := range r.Networks {
		if n == network {
			return true
		}
	}
	return false
}

// Resolve validates the raw strings and returns typed values. Every failure
// is closed: a config that cannot resolve never reaches a login attempt.
// Defaults only fill unset or empty settings — configured values pass through
// untouched. Error messages name the setting by its config-key tag
// (source-agnostic: env, file, and etcd all use the same key).
func (c Config) Resolve() (*Resolved, error) {
	out := &Resolved{OracleURL: strings.TrimSpace(c.OracleURL)}

	if out.OracleURL == "" {
		return nil, fmt.Errorf("oracle_url is required")
	}
	u, err := url.Parse(out.OracleURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("oracle_url must be an http(s) URL with a host, got %q", out.OracleURL)
	}
	// The oracle serves /v1/... at the root of the host; a path prefix would
	// produce wrong-prefix requests that look like an oracle outage.
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("oracle_url must not include a path prefix (the oracle serves /v1/... at the root), got %q", out.OracleURL)
	}

	networksRaw := strings.TrimSpace(c.Networks)
	if networksRaw == "" {
		networksRaw = defaultNetworks
	}
	networks := parseNetworks(networksRaw)
	if len(networks) == 0 {
		return nil, fmt.Errorf("networks: network allowlist is empty")
	}
	seen := make(map[string]bool, len(networks))
	for _, n := range networks {
		if n != networksAllowedMainnet && n != networksAllowedTestnet {
			return nil, fmt.Errorf("networks: unknown network %q (allowed: %s)", n, validNetworks)
		}
		if seen[n] {
			return nil, fmt.Errorf("networks: duplicate network %q", n)
		}
		seen[n] = true
	}
	out.Networks = networks

	ttlRaw := strings.TrimSpace(c.ChallengeTTL)
	if ttlRaw == "" {
		ttlRaw = defaultChallengeTTLS
	}
	ttl, err := time.ParseDuration(ttlRaw)
	if err != nil {
		return nil, fmt.Errorf("challenge_ttl: invalid duration %q: %w", ttlRaw, err)
	}
	if ttl < minChallengeTTL || ttl > maxChallengeTTL {
		return nil, fmt.Errorf("challenge_ttl must be between %s and %s, got %s",
			minChallengeTTL, maxChallengeTTL, ttl)
	}
	out.ChallengeTTL = ttl

	contractsRaw := strings.TrimSpace(c.AppContracts)
	if contractsRaw != "" {
		contracts, err := parseAppContracts(contractsRaw)
		if err != nil {
			return nil, err
		}
		for app, id := range contracts {
			switch app {
			case AppForge, AppDashsite, AppPinner:
			default:
				return nil, fmt.Errorf("app_contracts: unknown app policy %q (allowed: %s, %s, %s)",
					app, AppForge, AppDashsite, AppPinner)
			}
			id = strings.TrimSpace(id)
			if id == "" {
				return nil, fmt.Errorf("app_contracts: empty contract id for app %q", app)
			}
			// Contract ids exchanged with the oracle are lowercase hex (the
			// service normalizes Platform bs58 ids). A typo'd or uppercase id
			// would lock out the app at runtime via rule 9, so refuse it here.
			if !isLowercaseHex(id) {
				return nil, fmt.Errorf("app_contracts: contract id for app %q must be lowercase hex, got %q", app, id)
			}
			contracts[app] = id
		}
		out.AppContracts = contracts
	}

	connect, err := c.resolveConnect(out.Networks)
	if err != nil {
		return nil, err
	}
	out.Connect = connect

	return out, nil
}

// resolveConnect validates and defaults the dash-connect settings. Every
// setting is optional at boot (challenge-only deploys must start), but a set
// value must be coherent, and the flow refuses calls until AppID and
// ContractID are provided.
func (c Config) resolveConnect(networks []string) (ConnectConfig, error) {
	out := ConnectConfig{
		AppLabel:      strings.TrimSpace(c.ConnectAppLabel),
		SecurityLevel: strings.TrimSpace(c.ConnectSecurityLevel),
		BindingKind:   strings.TrimSpace(c.ConnectBindingKind),
		DocumentName:  strings.TrimSpace(c.ConnectDocumentName),
		CallbackURL:   strings.TrimSpace(c.ConnectCallbackURL),
	}
	if out.AppLabel == "" {
		out.AppLabel = defaultConnectAppLabel
	}
	if out.SecurityLevel == "" {
		out.SecurityLevel = defaultConnectSecurityLevel
	}
	if out.BindingKind == "" {
		out.BindingKind = defaultConnectBindingKind
	}

	if v := strings.TrimSpace(c.ConnectAppID); v != "" {
		if !isLowercaseHex(v) || len(v) != 64 {
			return ConnectConfig{}, fmt.Errorf("connect_app_id must be a 64-char lowercase hex contract id, got %q", v)
		}
		out.AppID = v
	}
	if v := strings.TrimSpace(c.ConnectContractID); v != "" {
		if !isLowercaseHex(v) || len(v) != 64 {
			return ConnectConfig{}, fmt.Errorf("connect_contract_id must be a 64-char lowercase hex contract id, got %q", v)
		}
		out.ContractID = v
	}

	switch out.SecurityLevel {
	case "HIGH", "CRITICAL":
	default:
		return ConnectConfig{}, fmt.Errorf("connect_security_level must be HIGH or CRITICAL, got %q", out.SecurityLevel)
	}
	switch out.BindingKind {
	case "singleContract", "documentType", "contractGroup":
	default:
		return ConnectConfig{}, fmt.Errorf("connect_binding_kind must be singleContract, documentType, or contractGroup, got %q", out.BindingKind)
	}
	if out.BindingKind == "documentType" && out.DocumentName == "" {
		return ConnectConfig{}, fmt.Errorf("connect_document_name is required when connect_binding_kind is documentType")
	}

	if v := strings.TrimSpace(c.ConnectBudget); v != "" {
		budget, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return ConnectConfig{}, fmt.Errorf("connect_budget must be a non-negative integer of credits, got %q", v)
		}
		out.Budget = budget
	}
	if out.BindingKind == "contractGroup" && out.Budget == 0 {
		return ConnectConfig{}, fmt.Errorf("connect_budget is required (non-zero) when connect_binding_kind is contractGroup")
	}

	if out.CallbackURL != "" {
		if !strings.HasPrefix(strings.ToLower(out.CallbackURL), "https://") {
			return ConnectConfig{}, fmt.Errorf("connect_callback_url must be an https URL, got %q", out.CallbackURL)
		}
	}

	if v := strings.TrimSpace(c.ConnectNetwork); v != "" {
		allowed := false
		for _, n := range networks {
			if n == v {
				allowed = true
				break
			}
		}
		if !allowed {
			return ConnectConfig{}, fmt.Errorf("connect_network %q is not in the networks allowlist", v)
		}
		out.Network = v
	} else if len(networks) > 0 {
		out.Network = networks[0]
	}
	return out, nil
}

// isLowercaseHex reports whether s is a non-empty lowercase hexadecimal string.
func isLowercaseHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}

// parseNetworks splits a comma-separated allowlist, trimming entries and
// dropping empties. Duplicates are rejected by Resolve; order is preserved.
func parseNetworks(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// parseAppContracts parses "forge=<id>,dashsite=<id>" pairs.
func parseAppContracts(raw string) (map[string]string, error) {
	out := make(map[string]string)
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		app, id, ok := strings.Cut(pair, "=")
		app = strings.TrimSpace(app)
		id = strings.TrimSpace(id)
		if !ok || app == "" || id == "" {
			return nil, fmt.Errorf("app_contracts: malformed pair %q (expected app=contract-id)", pair)
		}
		out[app] = id
	}
	return out, nil
}
