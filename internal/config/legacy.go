package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

var legacyTables = map[string]bool{
	"target":   true,
	"security": true,
	"tools":    true,
}

// legacyServerKeys are the removed leaves inside the still-live [server]
// table. The unified schema keeps server.http/stdio/timeouts/limits, so the
// whole table cannot be classified as legacy.
var legacyServerKeys = map[string]bool{
	"server.host":                  true,
	"server.port":                  true,
	"server.allow_insecure_remote": true,
	"server.auth_key":              true,
	"server.ssl_certfile":          true,
	"server.ssl_keyfile":           true,
}

func isLegacyKey(key string) bool {
	top := strings.SplitN(key, ".", 2)[0]
	return legacyTables[top] || legacyServerKeys[key]
}

// rejectLegacy reports every removed table through its most specific
// undecoded leaf. It never echoes a legacy secret or credential-path value.
func rejectLegacy(meta toml.MetaData, document map[string]any) error {
	for _, key := range undecodedLeafKeys(meta) {
		if !isLegacyKey(key) {
			continue
		}
		return legacyGuidance(key, document)
	}
	return nil
}

func rejectUnknown(meta toml.MetaData) error {
	for _, key := range undecodedLeafKeys(meta) {
		if isLegacyKey(key) {
			continue
		}
		return fmt.Errorf("unknown configuration key %q", key)
	}
	return nil
}

func undecodedLeafKeys(meta toml.MetaData) []string {
	set := map[string]bool{}
	for _, key := range meta.Undecoded() {
		set[key.String()] = true
	}
	leaves := make([]string, 0, len(set))
	for key := range set {
		prefix := key + "."
		hasChild := false
		for other := range set {
			if strings.HasPrefix(other, prefix) {
				hasChild = true
				break
			}
		}
		if !hasChild {
			leaves = append(leaves, key)
		}
	}
	sort.Strings(leaves)
	return leaves
}

func formatLegacyKey(key string) string {
	parts := strings.SplitN(key, ".", 2)
	if len(parts) == 1 {
		return "[" + parts[0] + "]"
	}
	return "[" + parts[0] + "]." + parts[1]
}

// legacyBool reads one legacy boolean without decoding any legacy value into
// runtime configuration. The second result is false when the value is absent
// or is not a TOML boolean.
func legacyBool(document map[string]any, key string) (bool, bool) {
	var current any = document
	for _, part := range strings.Split(key, ".") {
		table, ok := current.(map[string]any)
		if !ok {
			return false, false
		}
		current, ok = table[part]
		if !ok {
			return false, false
		}
	}
	value, ok := current.(bool)
	return value, ok
}

func legacyGuidance(key string, document map[string]any) error {
	display := formatLegacyKey(key)
	wrap := func(guidance string) error {
		return fmt.Errorf("legacy key %q is no longer supported: %s", display, guidance)
	}
	switch key {
	case "target.host":
		return wrap(`use targets.<id>.host in an explicit named profile; profile selection is always explicit`)
	case "target.user":
		return wrap(`use targets.<id>.username in an explicit named profile`)
	case "target.domain":
		return wrap(`use targets.<id>.domain in an explicit named RDP profile; a blank domain remains a local account`)
	case "target.password":
		return wrap(`move the inline secret to an operator-created protected file and reference it as credentials.<ref>.password_file with targets.<id>.credential_ref; the value is never copied by this loader`)
	case "target.pass_file":
		return wrap(`register the file as credentials.<ref>.password_file in an operator-created protected file and link it with targets.<id>.credential_ref; do not keep a separate password_file field`)
	case "target.width":
		return wrap(`use targets.<id>.session.width in an explicit named RDP profile`)
	case "target.height":
		return wrap(`use targets.<id>.session.height in an explicit named RDP profile`)
	case "target.agent_exe":
		return wrap(`use targets.<id>.agent.binary in an explicit named RDP profile`)
	case "target.no_agent":
		return wrap(`use targets.<id>.agent.disabled with the opposite boolean meaning`)
	case "target.tls_cert_sha256":
		return wrap(`use targets.<id>.trust.certificate_sha256; the pin remains operator configuration, never a per-call override`)
	case "target.tls_skip_verify":
		if insecure, ok := legacyBool(document, key); ok {
			if insecure {
				return wrap(`an insecure enabled value is incompatible with the unified TLS verification policy; remove it and configure an explicit certificate pin or trusted certificate store`)
			}
			return wrap(`the secure disabled value is obsolete; remove it because the unified configuration always verifies TLS`)
		}
		return wrap(`an uninterpretable or insecure value is incompatible with the unified TLS verification policy, where verification is always on; remove it`)
	case "server.host":
		return wrap(`use one server.http.address host:port for every HTTP role; per-run listener flags are removed`)
	case "server.port":
		return wrap(`use one server.http.address host:port for every HTTP role; per-run listener flags are removed`)
	case "server.allow_insecure_remote":
		if insecure, ok := legacyBool(document, key); ok {
			if insecure {
				return wrap(`an enabled insecure remote listener is incompatible with the unified TLS plus verified OAuth policy; remove it and configure server.http TLS and server.http.oauth`)
			}
			return wrap(`the secure disabled value is obsolete; remove it because network HTTP always requires TLS and OAuth`)
		}
		return wrap(`an uninterpretable or insecure listener value is incompatible with the unified TLS plus verified OAuth policy; remove it`)
	case "server.auth_key":
		return wrap(`the legacy standalone-agent bearer key is not accepted; integrated and standalone HTTP are MCP resource servers using OAuth; delete the value without copying it`)
	case "server.ssl_certfile":
		return wrap(`use server.http.certificate_file`)
	case "server.ssl_keyfile":
		return wrap(`use server.http.key_file`)
	case "security.ip_allowlist":
		return wrap(`use server.http.client_ip_allowlist for both integrated and standalone HTTP; it checks the actual RemoteAddr and never trusts forwarded identity headers`)
	case "security.enable_tier3":
		return wrap(`use rdp.tools.tier3_enabled for explicit destructive-tool selection`)
	case "security.disable_tier2":
		if disable, ok := legacyBool(document, key); ok {
			return wrap(fmt.Sprintf(`invert the legacy negative flag to rdp.tools.tier2_enabled = %t in the unified file`, !disable))
		}
		return wrap(`invert the legacy negative flag into the positive rdp.tools.tier2_enabled key; this value is not an interpretable boolean`)
	case "security.oauth_client_id":
		return wrap(`legacy standalone-agent OAuth client settings are not the integrated MCP resource server; configure server.http.oauth with trusted issuer, audience and JWKS instead`)
	case "security.oauth_client_secret":
		return wrap(`the legacy standalone-agent OAuth client secret is not copied; the integrated MCP resource server needs no client secret; configure server.http.oauth issuer, audience and JWKS`)
	case "security.oauth_redirect_uris":
		return wrap(`legacy standalone-agent OAuth redirect URIs do not apply to the integrated MCP resource server; remove them and configure server.http.oauth for token validation`)
	case "tools.enable":
		return wrap(`use rdp.tools.enabled in the unified file; CLI tool-selection flags have no precedence`)
	case "tools.exclude":
		return wrap(`use rdp.tools.disabled in the unified file; exclusions remain explicit and are not weakened by flags`)
	}
	if len(strings.SplitN(key, ".", 2)) == 1 {
		return wrap(`this removed legacy configuration table has no runtime equivalent; migrate supported values to the unified keys documented in docs/migration.md`)
	}
	return wrap(`this legacy setting has no runtime equivalent; see docs/migration.md for the unified migration table`)
}
