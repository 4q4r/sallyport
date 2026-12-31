package access

import (
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	defaultPageLimit = int32(100)
	maxPageLimit     = int32(1000)
)

// Policy is an immutable authorization snapshot plus synchronized,
// principal-scoped revocation state. Configuration changes require a restart
// and a new Policy; an existing target ID is never retargeted in place.
type Policy struct {
	opts        contract.AccessPolicy
	targets     []contract.Target
	targetByID  map[contract.TargetID]contract.Target
	credentials map[contract.CredentialRef]contract.CredentialSource
	grants      map[contract.PrincipalID]contract.Grant

	mu      sync.RWMutex
	revoked map[contract.PrincipalID]struct{}
}

// NewPolicy validates and defensively copies one configured authorization
// snapshot. It never reads a credential file, resolves a name or dials.
func NewPolicy(opts contract.AccessPolicy) (*Policy, error) {
	if opts.LocalPrincipal == "" {
		return nil, fmtErrorf("access policy: local principal is required")
	}
	if opts.AllowAnySSHResolvedIP && len(opts.AllowedSSHResolvedIPs) > 0 {
		return nil, fmtErrorf("access policy: wildcard resolved-IP policy must be the only entry")
	}
	p := &Policy{
		opts:        clonePolicy(opts),
		targetByID:  map[contract.TargetID]contract.Target{},
		credentials: map[contract.CredentialRef]contract.CredentialSource{},
		grants:      map[contract.PrincipalID]contract.Grant{},
		revoked:     map[contract.PrincipalID]struct{}{},
	}
	for _, credential := range p.opts.Credentials {
		if credential.Ref == "" {
			return nil, fmtErrorf("access policy: credential reference is required")
		}
		if _, exists := p.credentials[credential.Ref]; exists {
			return nil, fmtErrorf("access policy: duplicate credential %q", credential.Ref)
		}
		if !validCredentialKind(credential.Kind) {
			return nil, fmtErrorf("access policy: credential %q has unknown kind %q", credential.Ref, credential.Kind)
		}
		p.credentials[credential.Ref] = credential
	}
	for _, target := range p.opts.Targets {
		if _, exists := p.targetByID[target.ID]; exists {
			return nil, fmtErrorf("access policy: duplicate target %q", target.ID)
		}
		if err := p.validateTarget(target); err != nil {
			return nil, err
		}
		p.targetByID[target.ID] = target
		p.targets = append(p.targets, target)
	}
	sort.Slice(p.targets, func(i, j int) bool { return p.targets[i].ID < p.targets[j].ID })
	for _, grant := range p.opts.Grants {
		if grant.Principal == "" {
			return nil, fmtErrorf("access policy: grant principal is required")
		}
		if grant.Principal == p.opts.LocalPrincipal {
			return nil, fmtErrorf("access policy: grant for the reserved local principal is not allowed")
		}
		if _, exists := p.grants[grant.Principal]; exists {
			return nil, fmtErrorf("access policy: duplicate grant for principal %q", grant.Principal)
		}
		for _, targetID := range grant.Targets {
			if _, ok := p.targetByID[targetID]; !ok {
				return nil, fmtErrorf("access policy: grant for %q references unknown target %q", grant.Principal, targetID)
			}
		}
		for _, ref := range grant.Credentials {
			if _, ok := p.credentials[ref]; !ok {
				return nil, fmtErrorf("access policy: grant for %q references unknown credential %q", grant.Principal, ref)
			}
		}
		if grant.RawSSH {
			if !opts.AllowRawSSH {
				return nil, fmtErrorf("access policy: grant for %q enables raw SSH while the operator policy is disabled", grant.Principal)
			}
			if !grantHasSSHCredential(grant, p.credentials) {
				return nil, fmtErrorf("access policy: raw SSH grant for %q requires an SSH credential", grant.Principal)
			}
		}
		p.grants[grant.Principal] = grant
	}
	if opts.AllowRawSSH {
		if len(opts.AllowedSSHHosts) == 0 || (len(opts.AllowedSSHResolvedIPs) == 0 && !opts.AllowAnySSHResolvedIP) {
			return nil, fmtErrorf("access policy: raw SSH requires host and resolved-IP policy")
		}
		if !policyHasSSHCredential(p.credentials) {
			return nil, fmtErrorf("access policy: raw SSH requires at least one registered SSH credential")
		}
	}
	return p, nil
}

func (p *Policy) validateTarget(target contract.Target) error {
	if target.ID == "" {
		return fmtErrorf("access policy: target ID is required")
	}
	switch target.Protocol {
	case contract.Protocol("ssh"), contract.Protocol("rdp"):
	default:
		return fmtErrorf("access policy: target %q has unknown protocol %q", target.ID, target.Protocol)
	}
	switch target.Mode {
	case contract.TargetMode("remote"):
		if target.Host == "" || target.Username == "" || target.CredentialRef == "" {
			return fmtErrorf("access policy: remote target %q requires host, username and credential", target.ID)
		}
		credential, ok := p.credentials[target.CredentialRef]
		if !ok {
			return fmtErrorf("access policy: target %q references unknown credential %q", target.ID, target.CredentialRef)
		}
		if !credentialKindMatchesProtocol(credential.Kind, target.Protocol) {
			return fmtErrorf("access policy: target %q credential %q does not authenticate %q", target.ID, credential.Ref, target.Protocol)
		}
		if target.Protocol == contract.Protocol("ssh") {
			if err := p.validateNamedSSHTarget(target); err != nil {
				return err
			}
		} else if target.AllowAnyResolvedIP {
			return fmtErrorf("access policy: target %q carries SSH resolved-IP policy", target.ID)
		}
	case contract.TargetMode("local"):
		if target.Protocol != contract.Protocol("rdp") {
			return fmtErrorf("access policy: local target %q requires the RDP protocol", target.ID)
		}
		if target.Host != "" || target.Port != 0 || target.Username != "" || target.Domain != "" || target.CredentialRef != "" || len(target.AllowedResolvedIPs) > 0 || target.AllowAnyResolvedIP {
			return fmtErrorf("access policy: local target %q carries remote identity", target.ID)
		}
		if target.Session != (contract.SessionOptions{}) || target.Agent != (contract.AgentOptions{}) || target.Trust != (contract.TrustPolicy{}) {
			return fmtErrorf("access policy: local target %q carries outbound session, agent or trust settings", target.ID)
		}
	default:
		return fmtErrorf("access policy: target %q has unknown mode %q", target.ID, target.Mode)
	}
	return nil
}

// validateNamedSSHTarget rechecks the operator SSH host and resolved-IP
// policy for a configured profile. Configuration already validates this, but
// a directly constructed AccessPolicy must not be able to register a named
// SSH target that the raw-endpoint policy would reject.
func (p *Policy) validateNamedSSHTarget(target contract.Target) error {
	host, err := canonicalHost(target.Host)
	if err != nil {
		return fmtErrorf("access policy: target %q has an invalid host", target.ID)
	}
	if len(p.opts.AllowedSSHHosts) == 0 || (len(p.opts.AllowedSSHResolvedIPs) == 0 && !p.opts.AllowAnySSHResolvedIP) {
		return fmtErrorf("access policy: target %q requires SSH host and resolved-IP policy", target.ID)
	}
	if !matchesAnyPattern(p.opts.AllowedSSHHosts, host) {
		return fmtErrorf("access policy: target %q host %q does not match the SSH host policy", target.ID, target.Host)
	}
	if target.AllowAnyResolvedIP {
		if len(target.AllowedResolvedIPs) > 0 {
			return fmtErrorf("access policy: target %q mixes wildcard and exact resolved IPs", target.ID)
		}
		if !p.opts.AllowAnySSHResolvedIP {
			return fmtErrorf("access policy: target %q wildcard resolved IPs widens the SSH resolved-IP policy", target.ID)
		}
	} else {
		if len(target.AllowedResolvedIPs) == 0 {
			return fmtErrorf("access policy: target %q requires a nonempty resolved-IP subset", target.ID)
		}
		if !p.opts.AllowAnySSHResolvedIP {
			for _, addr := range target.AllowedResolvedIPs {
				if !containsAddr(p.opts.AllowedSSHResolvedIPs, addr) {
					return fmtErrorf("access policy: target %q resolved IP %s widens the SSH resolved-IP policy", target.ID, addr)
				}
			}
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil && !target.AllowAnyResolvedIP && !containsAddr(target.AllowedResolvedIPs, addr) {
		return fmtErrorf("access policy: target %q IP host %s is not in the effective resolved-IP policy", target.ID, addr)
	}
	return nil
}

func validCredentialKind(kind string) bool {
	switch kind {
	case "ssh_password", "ssh_key", "ssh_agent", "rdp_password":
		return true
	default:
		return false
	}
}

func isSSHKind(kind string) bool {
	return kind == "ssh_password" || kind == "ssh_key" || kind == "ssh_agent"
}

func credentialKindMatchesProtocol(kind string, protocol contract.Protocol) bool {
	switch protocol {
	case contract.Protocol("rdp"):
		return kind == "rdp_password"
	case contract.Protocol("ssh"):
		return isSSHKind(kind)
	default:
		return false
	}
}

func policyHasSSHCredential(credentials map[contract.CredentialRef]contract.CredentialSource) bool {
	for _, credential := range credentials {
		if isSSHKind(credential.Kind) {
			return true
		}
	}
	return false
}

func grantHasSSHCredential(grant contract.Grant, credentials map[contract.CredentialRef]contract.CredentialSource) bool {
	for _, ref := range grant.Credentials {
		if credential, ok := credentials[ref]; ok && isSSHKind(credential.Kind) {
			return true
		}
	}
	return false
}

// Resolve authorizes and returns the immutable configured target identity.
// Selection must be exactly one explicit profile or one complete raw endpoint.
func (p *Policy) Resolve(ctx context.Context, owner contract.Owner, selector contract.TargetSelection, tool contract.ToolName) (contract.Target, error) {
	if err := ctx.Err(); err != nil {
		return contract.Target{}, err
	}
	if p.isRevoked(owner.Principal) {
		return contract.Target{}, notFound()
	}
	switch {
	case selector.TargetID != "" && selector.Raw != nil:
		return contract.Target{}, invalidArgument("target_id and raw SSH are mutually exclusive")
	case selector.TargetID != "":
		target, ok := p.targetByID[selector.TargetID]
		if !ok || !p.targetAuthorized(owner.Principal, target, tool) {
			return contract.Target{}, notFound()
		}
		return cloneTarget(target), nil
	case selector.Raw != nil:
		return p.resolveRaw(owner, selector.Raw, tool)
	default:
		return contract.Target{}, invalidArgument("one target_id or raw SSH endpoint is required")
	}
}

func (p *Policy) resolveRaw(owner contract.Owner, raw *contract.RawSSH, tool contract.ToolName) (contract.Target, error) {
	if !p.opts.AllowRawSSH {
		return contract.Target{}, notFound()
	}
	// Raw endpoints are SSH only; an RDP tool can never select one.
	if protocol, ok := toolProtocol(tool); !ok || protocol != contract.Protocol("ssh") {
		return contract.Target{}, notFound()
	}
	if !p.isLocal(owner.Principal) {
		grant, ok := p.grants[owner.Principal]
		if !ok || !grant.RawSSH || !containsTool(grant.Tools, tool) {
			return contract.Target{}, notFound()
		}
		if !containsCredential(grant.Credentials, raw.CredentialRef) {
			return contract.Target{}, notFound()
		}
	}
	host, err := canonicalHost(raw.Host)
	if err != nil || !validRawUsername(raw.Username) {
		return contract.Target{}, notFound()
	}
	if !matchesAnyPattern(p.opts.AllowedSSHHosts, host) {
		return contract.Target{}, notFound()
	}
	if addr, err := netip.ParseAddr(host); err == nil && !p.opts.AllowAnySSHResolvedIP && !containsAddr(p.opts.AllowedSSHResolvedIPs, addr) {
		return contract.Target{}, notFound()
	}
	credential, ok := p.credentials[raw.CredentialRef]
	if !ok || !isSSHKind(credential.Kind) {
		return contract.Target{}, notFound()
	}
	port := raw.Port
	if port == 0 {
		port = 22
	}
	return contract.Target{
		Protocol:           contract.Protocol("ssh"),
		Mode:               contract.TargetMode("remote"),
		Host:               host,
		Port:               port,
		Username:           raw.Username,
		CredentialRef:      raw.CredentialRef,
		AllowedResolvedIPs: append([]netip.Addr(nil), p.opts.AllowedSSHResolvedIPs...),
		AllowAnyResolvedIP: p.opts.AllowAnySSHResolvedIP,
		Tools:              []contract.ToolName{tool},
		Trust: contract.TrustPolicy{
			KnownHostsFile:   p.opts.SSHKnownHostsFile,
			PendingTrustFile: p.opts.SSHPendingTrustFile,
		},
	}, nil
}

// Check revalidates one private application binding against the current
// immutable policy. Every foreign, forged or stale surface is not_found.
func (p *Policy) Check(ctx context.Context, owner contract.Owner, binding contract.Binding, tool contract.ToolName) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.isRevoked(owner.Principal) || owner.ServerGeneration == "" {
		return notFound()
	}
	if binding.Owner.Principal != owner.Principal || binding.Owner.ServerGeneration != owner.ServerGeneration {
		return notFound()
	}
	if binding.TargetID != "" {
		if binding.Target.ID != binding.TargetID {
			return notFound()
		}
		configured, ok := p.targetByID[binding.TargetID]
		if !ok || !targetsEquivalent(configured, binding.Target) {
			return notFound()
		}
		if !p.targetAuthorized(owner.Principal, configured, tool) {
			return notFound()
		}
		return nil
	}
	if binding.Target.ID != "" {
		return notFound()
	}
	raw := &contract.RawSSH{
		Host:          binding.Target.Host,
		Port:          binding.Target.Port,
		Username:      binding.Target.Username,
		CredentialRef: binding.Target.CredentialRef,
	}
	// Canonical re-resolution is the authorization decision. The binding must
	// match the canonical target field-for-field, so a forged protocol, mode,
	// resolved-IP set, path list or tool list cannot ride a valid raw endpoint
	// past Check and reach a backend.
	canonical, err := p.resolveRaw(owner, raw, tool)
	if err != nil || !targetsEquivalent(canonical, binding.Target) {
		return notFound()
	}
	return nil
}

// Credential returns the configured credential source only after both the
// target and the principal's credential grant are authorized.
func (p *Policy) Credential(ctx context.Context, owner contract.Owner, target contract.Target) (contract.CredentialSource, error) {
	if err := ctx.Err(); err != nil {
		return contract.CredentialSource{}, err
	}
	if p.isRevoked(owner.Principal) {
		return contract.CredentialSource{}, notFound()
	}
	if target.ID == "" {
		raw := &contract.RawSSH{Host: target.Host, Port: target.Port, Username: target.Username, CredentialRef: target.CredentialRef}
		if !p.opts.AllowRawSSH {
			return contract.CredentialSource{}, notFound()
		}
		if !p.isLocal(owner.Principal) {
			grant, ok := p.grants[owner.Principal]
			if !ok || !grant.RawSSH || !containsCredential(grant.Credentials, target.CredentialRef) {
				return contract.CredentialSource{}, notFound()
			}
		}
		host, err := canonicalHost(raw.Host)
		if err != nil || !validRawUsername(raw.Username) || !matchesAnyPattern(p.opts.AllowedSSHHosts, host) {
			return contract.CredentialSource{}, notFound()
		}
		if target.AllowAnyResolvedIP != p.opts.AllowAnySSHResolvedIP {
			return contract.CredentialSource{}, notFound()
		}
		if target.Trust != (contract.TrustPolicy{
			KnownHostsFile:   p.opts.SSHKnownHostsFile,
			PendingTrustFile: p.opts.SSHPendingTrustFile,
		}) {
			return contract.CredentialSource{}, notFound()
		}
		if p.opts.AllowAnySSHResolvedIP {
			if len(target.AllowedResolvedIPs) != 0 {
				return contract.CredentialSource{}, notFound()
			}
		} else if !slices.Equal(target.AllowedResolvedIPs, p.opts.AllowedSSHResolvedIPs) {
			return contract.CredentialSource{}, notFound()
		}
		if addr, err := netip.ParseAddr(host); err == nil && !p.opts.AllowAnySSHResolvedIP && !containsAddr(p.opts.AllowedSSHResolvedIPs, addr) {
			return contract.CredentialSource{}, notFound()
		}
		credential, ok := p.credentials[target.CredentialRef]
		if !ok || !isSSHKind(credential.Kind) {
			return contract.CredentialSource{}, notFound()
		}
		return credential, nil
	}
	configured, ok := p.targetByID[target.ID]
	if !ok || !targetsEquivalent(configured, target) {
		return contract.CredentialSource{}, notFound()
	}
	if !p.principalCanUseTarget(owner.Principal, configured.ID) {
		return contract.CredentialSource{}, notFound()
	}
	if configured.CredentialRef == "" {
		return contract.CredentialSource{}, credentialNotAuthorized()
	}
	credential, ok := p.credentials[configured.CredentialRef]
	if !ok {
		return contract.CredentialSource{}, notFound()
	}
	if !p.isLocal(owner.Principal) {
		grant := p.grants[owner.Principal]
		if !containsCredential(grant.Credentials, configured.CredentialRef) {
			return contract.CredentialSource{}, credentialNotAuthorized()
		}
	}
	return credential, nil
}

// Targets lists only safe authorized metadata, sorted by target ID.
func (p *Policy) Targets(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.TargetPage, error) {
	if err := ctx.Err(); err != nil {
		return contract.TargetPage{}, err
	}
	if p.isRevoked(owner.Principal) {
		return contract.TargetPage{}, notFound()
	}
	if q.Limit < 0 {
		return contract.TargetPage{}, invalidArgument("limit must not be negative")
	}
	limit := q.Limit
	if limit == 0 {
		limit = defaultPageLimit
	}
	if limit > maxPageLimit {
		return contract.TargetPage{}, invalidArgument("limit exceeds the configured maximum")
	}
	items := make([]contract.TargetInfo, 0, len(p.targets))
	for _, target := range p.targets {
		capabilities, ok := p.visibleCapabilities(owner.Principal, target)
		if !ok {
			continue
		}
		items = append(items, contract.TargetInfo{
			ID:           target.ID,
			Label:        target.Label,
			Protocol:     target.Protocol,
			Mode:         target.Mode,
			Capabilities: capabilities,
		})
	}
	start := 0
	if q.Cursor != "" {
		last, err := decodeCursor(q.Cursor)
		if err != nil {
			return contract.TargetPage{}, notFound()
		}
		found := false
		for i, item := range items {
			if string(item.ID) == last {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return contract.TargetPage{}, notFound()
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := start + int(limit)
	if end > len(items) {
		end = len(items)
	}
	page := contract.TargetPage{
		Items: append([]contract.TargetInfo(nil), items[start:end]...),
		Limit: limit,
	}
	if end < len(items) {
		page.NextCursor = encodeCursor(items[end-1].ID)
	}
	return page, nil
}

// Revoke makes every new or continued authorization decision for the
// principal fail until a new Policy snapshot is constructed.
func (p *Policy) Revoke(ctx context.Context, principal contract.PrincipalID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if principal == "" {
		return invalidArgument("principal is required")
	}
	p.mu.Lock()
	p.revoked[principal] = struct{}{}
	p.mu.Unlock()
	return nil
}

func (p *Policy) isRevoked(principal contract.PrincipalID) bool {
	p.mu.RLock()
	_, revoked := p.revoked[principal]
	p.mu.RUnlock()
	return revoked
}

func (p *Policy) isLocal(principal contract.PrincipalID) bool {
	return principal != "" && principal == p.opts.LocalPrincipal
}

func (p *Policy) targetAuthorized(principal contract.PrincipalID, target contract.Target, tool contract.ToolName) bool {
	if !profileAllowsTool(target, tool) {
		return false
	}
	if p.isLocal(principal) {
		return true
	}
	grant, ok := p.grants[principal]
	return ok && containsTarget(grant.Targets, target.ID) && containsTool(grant.Tools, tool)
}

func (p *Policy) principalCanUseTarget(principal contract.PrincipalID, id contract.TargetID) bool {
	if p.isLocal(principal) {
		return true
	}
	grant, ok := p.grants[principal]
	return ok && containsTarget(grant.Targets, id)
}

func (p *Policy) visibleCapabilities(principal contract.PrincipalID, target contract.Target) ([]contract.ToolName, bool) {
	usable := usableTools(target)
	if p.isLocal(principal) {
		return usable, true
	}
	grant, ok := p.grants[principal]
	if !ok || !containsTarget(grant.Targets, target.ID) {
		return nil, false
	}
	out := make([]contract.ToolName, 0, len(usable))
	for _, tool := range usable {
		if containsTool(grant.Tools, tool) {
			out = append(out, tool)
		}
	}
	return out, len(out) > 0
}

// usableTools keeps only tools whose protocol matches the profile, so a
// directly constructed policy cannot advertise a cross-protocol capability.
func usableTools(target contract.Target) []contract.ToolName {
	out := make([]contract.ToolName, 0, len(target.Tools))
	for _, tool := range target.Tools {
		if protocol, ok := toolProtocol(tool); ok && protocol == target.Protocol {
			out = append(out, tool)
		}
	}
	return out
}

func validRawUsername(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && !hasControl(name)
}

func profileAllowsTool(target contract.Target, tool contract.ToolName) bool {
	if !containsTool(target.Tools, tool) {
		return false
	}
	protocol, ok := toolProtocol(tool)
	return ok && protocol == target.Protocol
}

func toolProtocol(tool contract.ToolName) (contract.Protocol, bool) {
	value := string(tool)
	switch {
	case strings.HasPrefix(value, "ssh_"):
		return contract.Protocol("ssh"), true
	case strings.HasPrefix(value, "rdp_"):
		return contract.Protocol("rdp"), true
	default:
		return "", false
	}
}

func containsTarget(list []contract.TargetID, id contract.TargetID) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

func containsTool(list []contract.ToolName, tool contract.ToolName) bool {
	for _, item := range list {
		if item == tool {
			return true
		}
	}
	return false
}

func containsCredential(list []contract.CredentialRef, ref contract.CredentialRef) bool {
	for _, item := range list {
		if item == ref {
			return true
		}
	}
	return false
}

func containsAddr(list []netip.Addr, addr netip.Addr) bool {
	for _, item := range list {
		if item == addr {
			return true
		}
	}
	return false
}

func targetsEquivalent(a, b contract.Target) bool {
	a.Ref = ""
	b.Ref = ""
	return reflect.DeepEqual(a, b)
}

func encodeCursor(id contract.TargetID) contract.Cursor {
	return contract.Cursor(base64.RawURLEncoding.EncodeToString([]byte("v1:" + string(id))))
}

func decodeCursor(cursor contract.Cursor) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(string(cursor))
	if err != nil || !strings.HasPrefix(string(decoded), "v1:") {
		return "", fmtErrorf("invalid cursor")
	}
	return strings.TrimPrefix(string(decoded), "v1:"), nil
}

func clonePolicy(opts contract.AccessPolicy) contract.AccessPolicy {
	out := opts
	out.AllowedSSHHosts = append([]string(nil), opts.AllowedSSHHosts...)
	out.AllowedSSHResolvedIPs = append([]netip.Addr(nil), opts.AllowedSSHResolvedIPs...)
	out.Targets = make([]contract.Target, len(opts.Targets))
	for i, target := range opts.Targets {
		out.Targets[i] = cloneTarget(target)
	}
	out.Credentials = append([]contract.CredentialSource(nil), opts.Credentials...)
	out.Grants = make([]contract.Grant, len(opts.Grants))
	for i, grant := range opts.Grants {
		out.Grants[i] = cloneGrant(grant)
	}
	return out
}

func cloneTarget(target contract.Target) contract.Target {
	out := target
	out.AllowedResolvedIPs = append([]netip.Addr(nil), target.AllowedResolvedIPs...)
	out.AllowedPaths = append([]string(nil), target.AllowedPaths...)
	out.Tools = append([]contract.ToolName(nil), target.Tools...)
	return out
}

func cloneGrant(grant contract.Grant) contract.Grant {
	out := grant
	out.Targets = append([]contract.TargetID(nil), grant.Targets...)
	out.Tools = append([]contract.ToolName(nil), grant.Tools...)
	out.Credentials = append([]contract.CredentialRef(nil), grant.Credentials...)
	return out
}
