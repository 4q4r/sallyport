package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

type sshPolicy struct {
	enabled          bool
	hosts            []string
	resolved         []netip.Addr
	resolvedSet      map[netip.Addr]bool
	allowAny         bool
	knownHostsFile   string
	pendingTrustFile string
}

func buildPolicy(raw *rawConfig, dir string, limits contract.Limits) (contract.AccessPolicy, RDPToolPolicy, error) {
	credentials, credentialList, err := buildCredentials(raw.Credentials, dir)
	if err != nil {
		return contract.AccessPolicy{}, RDPToolPolicy{}, err
	}
	rdpTools, err := buildRDPTools(raw.RDP.Tools)
	if err != nil {
		return contract.AccessPolicy{}, RDPToolPolicy{}, err
	}
	sshPol, err := buildSSHPolicy(raw, dir)
	if err != nil {
		return contract.AccessPolicy{}, RDPToolPolicy{}, err
	}
	targets, targetByID, err := buildTargets(raw.Targets, dir, limits, credentials, sshPol, rdpTools)
	if err != nil {
		return contract.AccessPolicy{}, RDPToolPolicy{}, err
	}
	for _, target := range targets {
		if target.Protocol == protocolSSH && !hasSSHCredential(credentialList) {
			return contract.AccessPolicy{}, RDPToolPolicy{}, fmt.Errorf("targets.%s: SSH targets require a registered SSH credential", target.ID)
		}
	}
	if raw.SSH.AllowRawTargets && !hasSSHCredential(credentialList) {
		return contract.AccessPolicy{}, RDPToolPolicy{}, errors.New("ssh.allow_raw_targets requires at least one registered SSH credential")
	}
	grants, err := buildGrants(raw.Access.Grants, targetByID, credentials, raw.SSH.AllowRawTargets)
	if err != nil {
		return contract.AccessPolicy{}, RDPToolPolicy{}, err
	}
	policy := contract.AccessPolicy{
		LocalPrincipal:        localPrincipal,
		AllowRawSSH:           raw.SSH.AllowRawTargets,
		AllowedSSHHosts:       sshPol.hosts,
		AllowedSSHResolvedIPs: sshPol.resolved,
		AllowAnySSHResolvedIP: sshPol.allowAny,
		SSHKnownHostsFile:     sshPol.knownHostsFile,
		SSHPendingTrustFile:   sshPol.pendingTrustFile,
		Targets:               targets,
		Credentials:           credentialList,
		Grants:                grants,
	}
	return policy, rdpTools, nil
}

func buildCredentials(raw map[string]rawCredential, dir string) (map[string]contract.CredentialSource, []contract.CredentialSource, error) {
	refs := make([]string, 0, len(raw))
	for ref := range raw {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	byRef := make(map[string]contract.CredentialSource, len(refs))
	list := make([]contract.CredentialSource, 0, len(refs))
	for _, ref := range refs {
		if !validIdentifier(ref) {
			return nil, nil, fmt.Errorf("credentials.%s: credential reference must be 1..128 ASCII letters, digits, underscore or hyphen", ref)
		}
		entry := raw[ref]
		var source contract.CredentialSource
		source.Ref = contract.CredentialRef(ref)
		source.Kind = entry.Kind
		passwordFile, err := resolveOperatorPath(dir, entry.PasswordFile)
		if err != nil {
			return nil, nil, fmt.Errorf("credentials.%s.password_file: %w", ref, err)
		}
		keyFile, err := resolveOperatorPath(dir, entry.KeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("credentials.%s.key_file: %w", ref, err)
		}
		passphraseFile, err := resolveOperatorPath(dir, entry.PassphraseFile)
		if err != nil {
			return nil, nil, fmt.Errorf("credentials.%s.passphrase_file: %w", ref, err)
		}
		if entry.AgentEndpoint != "" && hasControl(entry.AgentEndpoint) {
			return nil, nil, fmt.Errorf("credentials.%s.agent_endpoint: contains a control character", ref)
		}
		source.PasswordFile = passwordFile
		source.KeyFile = keyFile
		source.PassphraseFile = passphraseFile
		source.AgentEndpoint = entry.AgentEndpoint

		switch entry.Kind {
		case "ssh_password":
			if entry.PasswordFile == "" || keyFile != "" || passphraseFile != "" || entry.AgentEndpoint != "" {
				return nil, nil, fmt.Errorf("credentials.%s: ssh_password requires only password_file", ref)
			}
		case "ssh_key":
			if entry.KeyFile == "" || passwordFile != "" || entry.AgentEndpoint != "" {
				return nil, nil, fmt.Errorf("credentials.%s: ssh_key requires key_file and optional passphrase_file only", ref)
			}
		case "ssh_agent":
			if entry.AgentEndpoint == "" || passwordFile != "" || keyFile != "" || passphraseFile != "" {
				return nil, nil, fmt.Errorf("credentials.%s: ssh_agent requires only agent_endpoint", ref)
			}
		case "rdp_password":
			if entry.PasswordFile == "" || keyFile != "" || passphraseFile != "" || entry.AgentEndpoint != "" {
				return nil, nil, fmt.Errorf("credentials.%s: rdp_password requires only password_file", ref)
			}
		default:
			return nil, nil, fmt.Errorf("credentials.%s: unknown credential kind %q", ref, entry.Kind)
		}
		byRef[ref] = source
		list = append(list, source)
	}
	return byRef, list, nil
}

func hasSSHCredential(credentials []contract.CredentialSource) bool {
	for _, credential := range credentials {
		if credential.Kind == "ssh_password" || credential.Kind == "ssh_key" || credential.Kind == "ssh_agent" {
			return true
		}
	}
	return false
}

func credentialMatchesProtocol(kind string, protocol contract.Protocol) bool {
	switch protocol {
	case protocolRDP:
		return kind == "rdp_password"
	case protocolSSH:
		return kind == "ssh_password" || kind == "ssh_key" || kind == "ssh_agent"
	default:
		return false
	}
}

func buildRDPTools(raw rawRDPTools) (RDPToolPolicy, error) {
	enabled, err := toolList("rdp.tools.enabled", raw.Enabled)
	if err != nil {
		return RDPToolPolicy{}, err
	}
	disabled, err := toolList("rdp.tools.disabled", raw.Disabled)
	if err != nil {
		return RDPToolPolicy{}, err
	}
	seen := map[contract.ToolName]string{}
	for _, tool := range enabled {
		seen[tool] = "enabled"
	}
	for _, tool := range disabled {
		if where, ok := seen[tool]; ok {
			return RDPToolPolicy{}, fmt.Errorf("rdp.tools: tool %q is listed in both %s and disabled", tool, where)
		}
		seen[tool] = "disabled"
	}
	return RDPToolPolicy{
		Tier2Enabled: raw.Tier2Enabled,
		Tier3Enabled: raw.Tier3Enabled,
		Enabled:      enabled,
		Disabled:     disabled,
	}, nil
}

func toolList(name string, values []string) ([]contract.ToolName, error) {
	out := make([]contract.ToolName, 0, len(values))
	seen := map[contract.ToolName]bool{}
	for i, value := range values {
		if !validIdentifier(value) {
			return nil, fmt.Errorf("%s[%d]: tool name must be 1..128 ASCII letters, digits, underscore or hyphen", name, i)
		}
		tool := contract.ToolName(value)
		if !strings.HasPrefix(value, "rdp_") {
			return nil, fmt.Errorf("%s[%d]: %q is not an RDP tool name", name, i, value)
		}
		if !seen[tool] {
			seen[tool] = true
			out = append(out, tool)
		}
	}
	return out, nil
}

func buildSSHPolicy(raw *rawConfig, dir string) (sshPolicy, error) {
	knownHostsFile, err := resolveOperatorPath(dir, raw.SSH.KnownHostsFile)
	if err != nil {
		return sshPolicy{}, fmt.Errorf("ssh.known_hosts_file: %w", err)
	}
	pendingTrustFile, err := resolveOperatorPath(dir, raw.SSH.PendingTrustFile)
	if err != nil {
		return sshPolicy{}, fmt.Errorf("ssh.pending_trust_file: %w", err)
	}
	enabled := raw.SSH.AllowRawTargets || len(raw.SSH.AllowedHosts) > 0 || len(raw.SSH.AllowedResolvedIPs) > 0
	for _, target := range raw.Targets {
		if target.Protocol == string(protocolSSH) {
			enabled = true
		}
	}
	trust := sshPolicy{knownHostsFile: knownHostsFile, pendingTrustFile: pendingTrustFile}
	if !enabled {
		return trust, nil
	}
	if len(raw.SSH.AllowedHosts) == 0 {
		return sshPolicy{}, errors.New("ssh.allowed_hosts: at least one entry is required when SSH is enabled")
	}
	if len(raw.SSH.AllowedResolvedIPs) == 0 {
		return sshPolicy{}, errors.New("ssh.allowed_resolved_ips: at least one exact address or \"*\" is required when SSH is enabled")
	}
	hosts := make([]string, 0, len(raw.SSH.AllowedHosts))
	seenPatterns := map[string]bool{}
	for i, pattern := range raw.SSH.AllowedHosts {
		canonical, err := canonicalHostPattern(pattern)
		if err != nil {
			return sshPolicy{}, fmt.Errorf("ssh.allowed_hosts[%d]: %w", i, err)
		}
		if !seenPatterns[canonical] {
			seenPatterns[canonical] = true
			hosts = append(hosts, canonical)
		}
	}
	resolved, allowAny, err := parseResolvedIPs("ssh.allowed_resolved_ips", raw.SSH.AllowedResolvedIPs)
	if err != nil {
		return sshPolicy{}, err
	}
	set := make(map[netip.Addr]bool, len(resolved))
	for _, addr := range resolved {
		set[addr] = true
	}
	return sshPolicy{enabled: true, hosts: hosts, resolved: resolved, resolvedSet: set, allowAny: allowAny, knownHostsFile: knownHostsFile, pendingTrustFile: pendingTrustFile}, nil
}

func buildTargets(raw map[string]rawTarget, dir string, limits contract.Limits, credentials map[string]contract.CredentialSource, sshPol sshPolicy, rdpTools RDPToolPolicy) ([]contract.Target, map[string]contract.Target, error) {
	ids := make([]string, 0, len(raw))
	for id := range raw {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	targets := make([]contract.Target, 0, len(ids))
	byID := make(map[string]contract.Target, len(ids))
	for _, id := range ids {
		target, err := buildTarget(id, raw[id], dir, limits, credentials, sshPol, rdpTools)
		if err != nil {
			return nil, nil, err
		}
		targets = append(targets, target)
		byID[id] = target
	}
	return targets, byID, nil
}

func buildTarget(id string, raw rawTarget, dir string, limits contract.Limits, credentials map[string]contract.CredentialSource, sshPol sshPolicy, rdpTools RDPToolPolicy) (contract.Target, error) {
	var target contract.Target
	if !validIdentifier(id) {
		return target, fmt.Errorf("targets.%s: target ID must be 1..128 ASCII letters, digits, underscore or hyphen", id)
	}
	protocol := contract.Protocol(raw.Protocol)
	switch protocol {
	case protocolSSH, protocolRDP:
	default:
		return target, fmt.Errorf("targets.%s.protocol: must be \"ssh\" or \"rdp\"", id)
	}
	mode := contract.TargetMode(raw.Mode)
	switch mode {
	case modeRemote, modeLocal:
	default:
		return target, fmt.Errorf("targets.%s.mode: must be \"remote\" or \"local\"", id)
	}
	if hasControl(raw.Label) || len(raw.Label) > 256 {
		return target, fmt.Errorf("targets.%s.label: must not contain control characters or exceed 256 bytes", id)
	}
	paths, err := normalizeAllowedPaths(id, raw.AllowedPaths)
	if err != nil {
		return target, err
	}
	tools, err := targetTools(id, raw.Tools, protocol, rdpTools)
	if err != nil {
		return target, err
	}

	target.ID = contract.TargetID(id)
	target.Protocol = protocol
	target.Mode = mode
	target.Label = raw.Label
	target.AllowedPaths = paths
	target.Tools = tools

	switch mode {
	case modeLocal:
		if protocol != protocolRDP {
			return target, fmt.Errorf("targets.%s: local profiles require protocol = \"rdp\"", id)
		}
		if raw.Host != "" || raw.Port != nil || raw.Username != "" || raw.Domain != "" || raw.CredentialRef != "" || raw.AllowedResolvedIPs != nil {
			return target, fmt.Errorf("targets.%s: a local profile must not set host, port, username, domain, credential_ref or allowed_resolved_ips", id)
		}
		if raw.Session.Width != 0 || raw.Session.Height != 0 {
			return target, fmt.Errorf("targets.%s: a local profile must not set outbound session dimensions", id)
		}
		if raw.Agent.Binary != "" || raw.Agent.Disabled {
			return target, fmt.Errorf("targets.%s: a local profile must not set outbound agent settings", id)
		}
		if raw.Trust.KnownHostsFile != "" || raw.Trust.PendingTrustFile != "" || raw.Trust.CertificateSHA256 != "" {
			return target, fmt.Errorf("targets.%s: a local profile must not set outbound trust settings", id)
		}
		narrowed, err := narrowLimits("targets."+id+".limits", limits, raw.Limits, protocol)
		if err != nil {
			return target, err
		}
		target.Limits = narrowed
		return target, nil

	case modeRemote:
		host, err := canonicalHost(raw.Host)
		if err != nil {
			return target, fmt.Errorf("targets.%s.host: %w", id, err)
		}
		target.Host = host
		port, err := targetPort(raw.Port, protocol)
		if err != nil {
			return target, fmt.Errorf("targets.%s.port: %w", id, err)
		}
		target.Port = port
		if raw.Username == "" || hasControl(raw.Username) {
			return target, fmt.Errorf("targets.%s.username: must be nonempty and free of control characters", id)
		}
		target.Username = raw.Username
		if raw.CredentialRef == "" {
			return target, fmt.Errorf("targets.%s.credential_ref: a remote profile requires an explicit credential reference", id)
		}
		credential, ok := credentials[raw.CredentialRef]
		if !ok {
			return target, fmt.Errorf("targets.%s.credential_ref: unknown credential %q", id, raw.CredentialRef)
		}
		if !credentialMatchesProtocol(credential.Kind, protocol) {
			return target, fmt.Errorf("targets.%s.credential_ref: credential kind %q does not authenticate protocol %q", id, credential.Kind, protocol)
		}
		target.CredentialRef = contract.CredentialRef(raw.CredentialRef)

		switch protocol {
		case protocolRDP:
			if raw.AllowedResolvedIPs != nil {
				return target, fmt.Errorf("targets.%s.allowed_resolved_ips: outbound exact-IP policy applies only to SSH profiles", id)
			}
			if raw.Trust.KnownHostsFile != "" || raw.Trust.PendingTrustFile != "" {
				return target, fmt.Errorf("targets.%s.trust: SSH known-hosts settings do not apply to RDP profiles", id)
			}
			target.Domain = raw.Domain
			if hasControl(raw.Domain) {
				return target, fmt.Errorf("targets.%s.domain: contains a control character", id)
			}
			session, err := targetSession(id, raw.Session)
			if err != nil {
				return target, err
			}
			target.Session = session
			if hasControl(raw.Agent.Binary) {
				return target, fmt.Errorf("targets.%s.agent.binary: contains a control character", id)
			}
			target.Agent = contract.AgentOptions{Binary: raw.Agent.Binary, Disabled: raw.Agent.Disabled}
			pin, err := normalizeCertificatePin(id, raw.Trust.CertificateSHA256)
			if err != nil {
				return target, err
			}
			target.Trust = contract.TrustPolicy{CertificateSHA256: pin}

		case protocolSSH:
			if raw.Domain != "" {
				return target, fmt.Errorf("targets.%s.domain: does not apply to SSH profiles", id)
			}
			if raw.Session.Width != 0 || raw.Session.Height != 0 {
				return target, fmt.Errorf("targets.%s.session: does not apply to SSH profiles", id)
			}
			if raw.Agent.Binary != "" || raw.Agent.Disabled {
				return target, fmt.Errorf("targets.%s.agent: does not apply to SSH profiles", id)
			}
			if raw.Trust.CertificateSHA256 != "" {
				return target, fmt.Errorf("targets.%s.trust.certificate_sha256: RDP certificate pins do not apply to SSH profiles", id)
			}
			if !sshPol.enabled {
				return target, fmt.Errorf("targets.%s: SSH profiles require ssh.allowed_hosts and ssh.allowed_resolved_ips", id)
			}
			if !matchesAnyHost(sshPol.hosts, host) {
				return target, fmt.Errorf("targets.%s.host: %q does not match any ssh.allowed_hosts entry", id, host)
			}
			resolved := sshPol.resolved
			resolvedSet := sshPol.resolvedSet
			allowAny := sshPol.allowAny
			if raw.AllowedResolvedIPs != nil {
				if len(raw.AllowedResolvedIPs) == 0 {
					return target, fmt.Errorf("targets.%s.allowed_resolved_ips: must not be empty when specified; omit it to inherit ssh.allowed_resolved_ips", id)
				}
				targetResolved, targetWildcard, err := parseResolvedIPs("targets."+id+".allowed_resolved_ips", raw.AllowedResolvedIPs)
				if err != nil {
					return target, err
				}
				if targetWildcard {
					if !sshPol.allowAny {
						return target, fmt.Errorf("targets.%s.allowed_resolved_ips: wildcard \"*\" widens ssh.allowed_resolved_ips", id)
					}
					resolved = nil
					resolvedSet = nil
					allowAny = true
				} else {
					if !sshPol.allowAny {
						for _, addr := range targetResolved {
							if !sshPol.resolvedSet[addr] {
								return target, fmt.Errorf("targets.%s.allowed_resolved_ips: %s widens ssh.allowed_resolved_ips", id, addr)
							}
						}
					}
					resolved = targetResolved
					resolvedSet = make(map[netip.Addr]bool, len(targetResolved))
					for _, addr := range targetResolved {
						resolvedSet[addr] = true
					}
					allowAny = false
				}
			}
			if addr, err := netip.ParseAddr(host); err == nil && !allowAny {
				if !resolvedSet[addr] {
					return target, fmt.Errorf("targets.%s.host: IP host %s is not listed in the effective allowed_resolved_ips set", id, addr)
				}
			}
			target.AllowedResolvedIPs = append([]netip.Addr(nil), resolved...)
			target.AllowAnyResolvedIP = allowAny
			knownHosts, err := resolveOperatorPath(dir, raw.Trust.KnownHostsFile)
			if err != nil {
				return target, fmt.Errorf("targets.%s.trust.known_hosts_file: %w", id, err)
			}
			pendingTrust, err := resolveOperatorPath(dir, raw.Trust.PendingTrustFile)
			if err != nil {
				return target, fmt.Errorf("targets.%s.trust.pending_trust_file: %w", id, err)
			}
			target.Trust = contract.TrustPolicy{KnownHostsFile: knownHosts, PendingTrustFile: pendingTrust}
		}

		narrowed, err := narrowLimits("targets."+id+".limits", limits, raw.Limits, protocol)
		if err != nil {
			return target, err
		}
		target.Limits = narrowed
		return target, nil
	}
	return target, fmt.Errorf("targets.%s: unsupported target mode", id)
}

func normalizeAllowedPaths(id string, values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for i, value := range values {
		if value == "" || hasControl(value) {
			return nil, fmt.Errorf("targets.%s.allowed_paths[%d]: must be nonempty and free of control characters", id, i)
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out, nil
}

func targetTools(id string, values []string, protocol contract.Protocol, rdpTools RDPToolPolicy) ([]contract.ToolName, error) {
	out := make([]contract.ToolName, 0, len(values))
	seen := map[contract.ToolName]bool{}
	for i, value := range values {
		if !validIdentifier(value) {
			return nil, fmt.Errorf("targets.%s.tools[%d]: tool name must be 1..128 ASCII letters, digits, underscore or hyphen", id, i)
		}
		switch protocol {
		case protocolRDP:
			if !strings.HasPrefix(value, "rdp_") {
				return nil, fmt.Errorf("targets.%s.tools[%d]: %q is not an RDP tool name", id, i, value)
			}
			if containsTool(rdpTools.Disabled, contract.ToolName(value)) {
				return nil, fmt.Errorf("targets.%s.tools[%d]: %q is globally disabled by rdp.tools.disabled", id, i, value)
			}
			if len(rdpTools.Enabled) > 0 && !containsTool(rdpTools.Enabled, contract.ToolName(value)) {
				return nil, fmt.Errorf("targets.%s.tools[%d]: %q is not selected by rdp.tools.enabled", id, i, value)
			}
		case protocolSSH:
			if !strings.HasPrefix(value, "ssh_") {
				return nil, fmt.Errorf("targets.%s.tools[%d]: %q is not an SSH tool name", id, i, value)
			}
		}
		tool := contract.ToolName(value)
		if !seen[tool] {
			seen[tool] = true
			out = append(out, tool)
		}
	}
	return out, nil
}

func containsTool(list []contract.ToolName, tool contract.ToolName) bool {
	for _, item := range list {
		if item == tool {
			return true
		}
	}
	return false
}

func targetPort(raw *int64, protocol contract.Protocol) (uint16, error) {
	if raw == nil {
		if protocol == protocolRDP {
			return 3389, nil
		}
		return 22, nil
	}
	if *raw < 1 || *raw > 65535 {
		return 0, errors.New("must be an integer from 1 to 65535")
	}
	return uint16(*raw), nil
}

func targetSession(id string, raw rawSession) (contract.SessionOptions, error) {
	if raw.Width < 0 || raw.Height < 0 || raw.Width > 16384 || raw.Height > 16384 {
		return contract.SessionOptions{}, fmt.Errorf("targets.%s.session: width and height must be between 0 and 16384", id)
	}
	return contract.SessionOptions{Width: int32(raw.Width), Height: int32(raw.Height)}, nil
}

func normalizeCertificatePin(id, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(value) != 64 {
		return "", fmt.Errorf("targets.%s.trust.certificate_sha256: must be 64 hexadecimal characters", id)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("targets.%s.trust.certificate_sha256: must be 64 hexadecimal characters", id)
	}
	return strings.ToLower(value), nil
}

func buildGrants(raw []rawGrant, targets map[string]contract.Target, credentials map[string]contract.CredentialSource, allowRaw bool) ([]contract.Grant, error) {
	grants := make([]contract.Grant, 0, len(raw))
	seenPrincipals := map[string]bool{}
	for i, entry := range raw {
		if !validIdentifier(entry.Principal) {
			return nil, fmt.Errorf("access.grants[%d].principal: must be a nonempty 1..128 ASCII identifier", i)
		}
		if entry.Principal == string(localPrincipal) {
			return nil, fmt.Errorf("access.grants[%d].principal: the local process principal is reserved and always uses the full configured profile set", i)
		}
		if seenPrincipals[entry.Principal] {
			return nil, fmt.Errorf("access.grants[%d].principal: duplicate grant for principal %q", i, entry.Principal)
		}
		seenPrincipals[entry.Principal] = true
		if len(entry.Tools) == 0 {
			return nil, fmt.Errorf("access.grants[%d].tools: at least one tool is required", i)
		}
		if len(entry.Targets) == 0 && !entry.RawSSH {
			return nil, fmt.Errorf("access.grants[%d].targets: a non-raw grant requires at least one target", i)
		}
		if entry.RawSSH && !allowRaw {
			return nil, fmt.Errorf("access.grants[%d].raw_ssh: ssh.allow_raw_targets = true is also required", i)
		}
		grant := contract.Grant{
			Principal: contract.PrincipalID(entry.Principal),
			RawSSH:    entry.RawSSH,
		}
		seenTargets := map[contract.TargetID]bool{}
		for j, id := range entry.Targets {
			if !validIdentifier(id) {
				return nil, fmt.Errorf("access.grants[%d].targets[%d]: invalid target ID", i, j)
			}
			if _, ok := targets[id]; !ok {
				return nil, fmt.Errorf("access.grants[%d].targets[%d]: unknown target %q", i, j, id)
			}
			targetID := contract.TargetID(id)
			if !seenTargets[targetID] {
				seenTargets[targetID] = true
				grant.Targets = append(grant.Targets, targetID)
			}
		}
		for j, value := range entry.Tools {
			if !validIdentifier(value) {
				return nil, fmt.Errorf("access.grants[%d].tools[%d]: invalid tool name", i, j)
			}
			grant.Tools = append(grant.Tools, contract.ToolName(value))
		}
		rawSSHCredential := false
		seenCredentials := map[contract.CredentialRef]bool{}
		for j, ref := range entry.Credentials {
			credential, ok := credentials[ref]
			if !ok {
				return nil, fmt.Errorf("access.grants[%d].credentials[%d]: unknown credential %q", i, j, ref)
			}
			if credential.Kind == "ssh_password" || credential.Kind == "ssh_key" || credential.Kind == "ssh_agent" {
				rawSSHCredential = true
			}
			credentialRef := contract.CredentialRef(ref)
			if !seenCredentials[credentialRef] {
				seenCredentials[credentialRef] = true
				grant.Credentials = append(grant.Credentials, credentialRef)
			}
		}
		if entry.RawSSH && !rawSSHCredential {
			return nil, fmt.Errorf("access.grants[%d].raw_ssh: an SSH credential must be granted for raw SSH", i)
		}
		grants = append(grants, grant)
	}
	return grants, nil
}

// --- target limit narrowing ----------------------------------------------

func narrowLimits(prefix string, base contract.Limits, raw rawTargetLimits, protocol contract.Protocol) (contract.Limits, error) {
	out := base
	var err error

	lowerInt := func(name string, value *int64, max int64) (int64, bool, error) {
		if value == nil {
			return 0, false, nil
		}
		if *value <= 0 {
			return 0, false, fmt.Errorf("%s.%s: must be positive", prefix, name)
		}
		if *value > max {
			return 0, false, fmt.Errorf("%s.%s: %d exceeds the global value %d; profiles may only narrow limits", prefix, name, *value, max)
		}
		return *value, true, nil
	}
	setInt64 := func(name string, value *int64, max *int64, dst *int64) error {
		v, ok, err := lowerInt(name, value, *max)
		if err != nil || !ok {
			return err
		}
		*max = v
		*dst = v
		return nil
	}
	setUint32 := func(name string, value *int64, max *uint32, dst *uint32) error {
		v, ok, err := lowerInt(name, value, int64(*max))
		if err != nil || !ok {
			return err
		}
		*max = uint32(v)
		*dst = uint32(v)
		return nil
	}
	setInt32 := func(name string, value *int64, max *int32, dst *int32) error {
		v, ok, err := lowerInt(name, value, int64(*max))
		if err != nil || !ok {
			return err
		}
		*max = int32(v)
		*dst = int32(v)
		return nil
	}
	setSeconds := func(name string, value *int64, max *time.Duration, dst *time.Duration) error {
		if value == nil {
			return nil
		}
		if *value <= 0 {
			return fmt.Errorf("%s.%s: must be positive", prefix, name)
		}
		if *value > int64(*max/time.Second) {
			return fmt.Errorf("%s.%s: %d seconds exceeds the global value %s; profiles may only narrow limits", prefix, name, *value, *max)
		}
		seconds := time.Duration(*value) * time.Second
		*max = seconds
		*dst = seconds
		return nil
	}
	setSecondsDefault := func(name string, value *int64, global time.Duration, dst *time.Duration) error {
		if value == nil {
			return nil
		}
		if *value <= 0 {
			return fmt.Errorf("%s.%s: must be positive", prefix, name)
		}
		if *value > int64(global/time.Second) {
			return fmt.Errorf("%s.%s: %d seconds exceeds the global default %s; a profile default may not widen the server default", prefix, name, *value, global)
		}
		*dst = time.Duration(*value) * time.Second
		return nil
	}

	if err = setInt64("page_bytes_default", raw.PageBytesDefault, &out.Output.PageBytesDefault, &out.Output.PageBytesDefault); err != nil {
		return out, err
	}
	if err = setInt64("page_bytes_max", raw.PageBytesMax, &out.Output.PageBytesMax, &out.Output.PageBytesMax); err != nil {
		return out, err
	}
	if err = setInt64("max_unread_bytes_per_result", raw.MaxUnreadBytesPerResult, &out.Output.MaxUnreadBytesPerResult, &out.Output.MaxUnreadBytesPerResult); err != nil {
		return out, err
	}
	if err = setUint32("max_results", raw.MaxResults, &out.Output.MaxResults, &out.Output.MaxResults); err != nil {
		return out, err
	}
	if err = setInt32("list_items_max", raw.ListItemsMax, &out.ListItemsMax, &out.ListItemsMax); err != nil {
		return out, err
	}
	if err = setInt64("max_upload_bytes", raw.MaxUploadBytes, &out.Input.MaxUploadBytes, &out.Input.MaxUploadBytes); err != nil {
		return out, err
	}
	if err = setInt64("max_staging_bytes", raw.MaxStagingBytes, &out.Input.MaxStagingBytes, &out.Input.MaxStagingBytes); err != nil {
		return out, err
	}

	anySSH := func() error {
		fields := []struct {
			name  string
			value *int64
		}{
			{"max_jobs", raw.MaxJobs},
			{"max_jobs_per_connection", raw.MaxJobsPerConnection},
			{"max_queued_per_connection", raw.MaxQueuedPerConnection},
			{"command_timeout_seconds", raw.CommandTimeoutSeconds},
			{"command_timeout_max_seconds", raw.CommandTimeoutMax},
		}
		for _, field := range fields {
			if field.value != nil {
				return fmt.Errorf("%s.%s: does not apply to %s profiles", prefix, field.name, protocol)
			}
		}
		return nil
	}
	anyRDP := func() error {
		fields := []struct {
			name  string
			value *int64
		}{
			{"max_operations", raw.MaxOperations},
			{"max_pending_tasks", raw.MaxPendingTasks},
			{"max_task_records", raw.MaxTaskRecords},
			{"max_task_history", raw.MaxTaskHistory},
			{"inline_result_bytes", raw.InlineResultBytes},
			{"max_elements", raw.MaxElements},
			{"max_image_width", raw.MaxImageWidth},
			{"max_image_pixels", raw.MaxImagePixels},
			{"shell_timeout_seconds", raw.ShellTimeoutSeconds},
			{"shell_timeout_max_seconds", raw.ShellTimeoutMax},
			{"tool_timeout_seconds", raw.ToolTimeoutSeconds},
			{"tool_timeout_max_seconds", raw.ToolTimeoutMax},
		}
		for _, field := range fields {
			if field.value != nil {
				return fmt.Errorf("%s.%s: does not apply to %s profiles", prefix, field.name, protocol)
			}
		}
		return nil
	}

	switch protocol {
	case protocolSSH:
		if err := anyRDP(); err != nil {
			return out, err
		}
		if err = setUint32("max_connections", raw.MaxConnections, &out.SSH.MaxConnections, &out.SSH.MaxConnections); err != nil {
			return out, err
		}
		if err = setUint32("max_jobs", raw.MaxJobs, &out.SSH.MaxJobs, &out.SSH.MaxJobs); err != nil {
			return out, err
		}
		if err = setUint32("max_jobs_per_connection", raw.MaxJobsPerConnection, &out.SSH.MaxJobsPerConnection, &out.SSH.MaxJobsPerConnection); err != nil {
			return out, err
		}
		if err = setUint32("max_queued_per_connection", raw.MaxQueuedPerConnection, &out.SSH.MaxQueuedPerConnection, &out.SSH.MaxQueuedPerConnection); err != nil {
			return out, err
		}
		if err = setSeconds("connect_timeout_seconds", raw.ConnectTimeoutSeconds, &out.SSH.ConnectTimeout, &out.SSH.ConnectTimeout); err != nil {
			return out, err
		}
		if err = setSecondsDefault("command_timeout_seconds", raw.CommandTimeoutSeconds, out.SSH.CommandTimeout, &out.SSH.CommandTimeout); err != nil {
			return out, err
		}
		if err = setSeconds("command_timeout_max_seconds", raw.CommandTimeoutMax, &out.SSH.CommandTimeoutMax, &out.SSH.CommandTimeoutMax); err != nil {
			return out, err
		}
	case protocolRDP:
		if err := anySSH(); err != nil {
			return out, err
		}
		if err = setUint32("max_connections", raw.MaxConnections, &out.RDP.MaxConnections, &out.RDP.MaxConnections); err != nil {
			return out, err
		}
		if err = setUint32("max_operations", raw.MaxOperations, &out.RDP.MaxOperations, &out.RDP.MaxOperations); err != nil {
			return out, err
		}
		if err = setUint32("max_pending_tasks", raw.MaxPendingTasks, &out.RDP.MaxPendingTasks, &out.RDP.MaxPendingTasks); err != nil {
			return out, err
		}
		if err = setUint32("max_task_records", raw.MaxTaskRecords, &out.RDP.MaxTaskRecords, &out.RDP.MaxTaskRecords); err != nil {
			return out, err
		}
		if err = setUint32("max_task_history", raw.MaxTaskHistory, &out.RDP.MaxTaskHistory, &out.RDP.MaxTaskHistory); err != nil {
			return out, err
		}
		if err = setInt64("inline_result_bytes", raw.InlineResultBytes, &out.RDP.InlineResultBytes, &out.RDP.InlineResultBytes); err != nil {
			return out, err
		}
		if err = setInt32("max_elements", raw.MaxElements, &out.RDP.MaxElements, &out.RDP.MaxElements); err != nil {
			return out, err
		}
		if err = setInt32("max_image_width", raw.MaxImageWidth, &out.RDP.MaxImageWidth, &out.RDP.MaxImageWidth); err != nil {
			return out, err
		}
		if err = setInt64("max_image_pixels", raw.MaxImagePixels, &out.RDP.MaxImagePixels, &out.RDP.MaxImagePixels); err != nil {
			return out, err
		}
		if err = setSeconds("connect_timeout_seconds", raw.ConnectTimeoutSeconds, &out.RDP.ConnectTimeout, &out.RDP.ConnectTimeout); err != nil {
			return out, err
		}
		if err = setSecondsDefault("shell_timeout_seconds", raw.ShellTimeoutSeconds, out.RDP.ShellTimeout, &out.RDP.ShellTimeout); err != nil {
			return out, err
		}
		if err = setSeconds("shell_timeout_max_seconds", raw.ShellTimeoutMax, &out.RDP.ShellTimeoutMax, &out.RDP.ShellTimeoutMax); err != nil {
			return out, err
		}
		if err = setSecondsDefault("tool_timeout_seconds", raw.ToolTimeoutSeconds, out.RDP.ToolTimeout, &out.RDP.ToolTimeout); err != nil {
			return out, err
		}
		if err = setSeconds("tool_timeout_max_seconds", raw.ToolTimeoutMax, &out.RDP.ToolTimeoutMax, &out.RDP.ToolTimeoutMax); err != nil {
			return out, err
		}
	default:
		return out, fmt.Errorf("%s: unsupported protocol", prefix)
	}

	// Re-run the complete cross-field invariant suite after narrowing. Scalar
	// lowering alone can break derived caps (for example a profile lowering
	// max_jobs below the inherited max_jobs_per_connection), so the same
	// relation validator used for global limits is the only correct gate.
	if err := validateLimitRelations(out); err != nil {
		return out, fmt.Errorf("%s: %w", prefix, err)
	}
	return out, nil
}

// --- host and IP policy --------------------------------------------------

func canonicalHost(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || hasControl(raw) {
		return "", errors.New("must be a nonempty host without whitespace or control characters")
	}
	if strings.ContainsAny(raw, "/\\@[]%?#*{}") {
		return "", errors.New("must be a canonical host name or IP literal without wildcards, ports or scheme syntax")
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("IPv6 zones are not supported")
		}
		return addr.Unmap().String(), nil
	}
	name := strings.ToLower(raw)
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return "", errors.New("must be a valid DNS name or IP literal")
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !validDNSLabel(label) {
			return "", errors.New("must be a valid DNS name or IP literal")
		}
	}
	return name, nil
}

func canonicalHostPattern(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || hasControl(raw) {
		return "", errors.New("must be a nonempty pattern without whitespace or control characters")
	}
	if !strings.ContainsAny(raw, "*?") {
		return canonicalHost(raw)
	}
	if strings.ContainsAny(raw, "/\\@[]%#{}:") {
		return "", errors.New("must be a host pattern using only '*' and '?' wildcards, without ports or scheme syntax")
	}
	name := strings.ToLower(raw)
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return "", errors.New("must be a valid host pattern")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return "", errors.New("must be a valid host pattern")
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '*', r == '?':
			default:
				return "", errors.New("must be a host pattern using only letters, digits, hyphen and '*'/'?' wildcards")
			}
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("host pattern labels must not start or end with a hyphen")
		}
	}
	return name, nil
}

func validDNSLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func matchesAnyHost(patterns []string, host string) bool {
	for _, pattern := range patterns {
		if matchHostPatternString(pattern, host) {
			return true
		}
	}
	return false
}

func matchHostPattern(pattern, host string) (bool, error) {
	canonicalPattern, err := canonicalHostPattern(pattern)
	if err != nil {
		return false, err
	}
	canonicalName, err := canonicalHost(host)
	if err != nil {
		return false, err
	}
	return matchHostPatternString(canonicalPattern, canonicalName), nil
}

func matchHostPatternString(pattern, host string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == host
	}
	p := []rune(pattern)
	h := []rune(host)
	pi, hi := 0, 0
	star := -1
	mark := 0
	for hi < len(h) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == h[hi]) {
			pi++
			hi++
			continue
		}
		if pi < len(p) && p[pi] == '*' {
			star = pi
			mark = hi
			pi++
			continue
		}
		if star >= 0 {
			pi = star + 1
			mark++
			hi = mark
			continue
		}
		return false
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// parseResolvedIPs accepts either exact IP literals or the sole wildcard entry
// "*". A wildcard mixed with exact addresses is a configuration error.
func parseResolvedIPs(name string, values []string) ([]netip.Addr, bool, error) {
	for i, value := range values {
		if value == "*" && len(values) != 1 {
			return nil, false, fmt.Errorf("%s[%d]: wildcard \"*\" must be the only entry", name, i)
		}
	}
	if len(values) == 1 && values[0] == "*" {
		return nil, true, nil
	}
	addrs, err := parseExactIPs(name, values)
	if err != nil {
		return nil, false, err
	}
	return addrs, false, nil
}

func parseExactIPs(name string, values []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(values))
	seen := map[netip.Addr]bool{}
	for i, value := range values {
		if value == "" || value != strings.TrimSpace(value) || hasControl(value) || strings.ContainsAny(value, "/%") {
			return nil, fmt.Errorf("%s[%d]: must be one exact IP address without a prefix or zone", name, i)
		}
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: invalid IP address", name, i)
		}
		if addr.Zone() != "" {
			return nil, fmt.Errorf("%s[%d]: IPv6 zones are not supported", name, i)
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, nil
}
