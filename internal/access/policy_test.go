package access

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
)

const (
	codeNotFound       = contract.ErrorCode("not_found")
	codeInvalid        = contract.ErrorCode("invalid_argument")
	codeUnauthorized   = contract.ErrorCode("credential_not_authorized")
	testServerGen      = contract.Generation("server-gen-1")
	testServerGenOther = contract.Generation("server-gen-2")
)

func fixturePolicy(t *testing.T, name string) *Policy {
	t.Helper()
	snap, err := config.Load(filepath.Join("..", "..", "testdata", "config", name))
	if err != nil {
		t.Fatalf("config.Load(%s): %v", name, err)
	}
	policy, err := NewPolicy(snap.Policy())
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	return policy
}

func owner(principal contract.PrincipalID) contract.Owner {
	return contract.Owner{Principal: principal, ServerGeneration: testServerGen}
}

func requireAccessError(t *testing.T, err error, code contract.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected access error %q, got nil", code)
	}
	var accessErr *Error
	if !errors.As(err, &accessErr) {
		t.Fatalf("error %T %q is not *access.Error", err, err)
	}
	if accessErr.Code != code {
		t.Fatalf("error code = %q, want %q (%v)", accessErr.Code, code, err)
	}
}

func targetByID(t *testing.T, policy *Policy, id contract.TargetID) contract.Target {
	t.Helper()
	for _, target := range policy.opts.Targets {
		if target.ID == id {
			return target
		}
	}
	t.Fatalf("target %q missing", id)
	return contract.Target{}
}

func TestTargetSelectionAndNarrowing(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()

	for _, tc := range []struct {
		principal contract.PrincipalID
		target    contract.TargetID
		tool      contract.ToolName
		ok        bool
	}{
		{"alice", "win", "rdp_snapshot", true},
		{"alice", "win", "rdp_click", true},
		{"alice", "linux", "ssh_execute", true},
		{"alice", "win", "ssh_execute", false},
		{"alice", "linux", "rdp_snapshot", false},
		{"bob", "win", "rdp_snapshot", true},
		{"bob", "win", "rdp_click", false},
		{"bob", "linux", "ssh_execute", false},
		{"local", "win", "rdp_snapshot", true},
		{"local", "linux", "ssh_execute", true},
		{"local", "localdesk", "rdp_snapshot", false},
	} {
		target, err := policy.Resolve(ctx, owner(tc.principal), contract.TargetSelection{TargetID: tc.target}, tc.tool)
		if tc.ok {
			if err != nil {
				t.Fatalf("Resolve(%s, %s, %s): %v", tc.principal, tc.target, tc.tool, err)
			}
			if target.ID != tc.target {
				t.Fatalf("Resolve returned target %q, want %q", target.ID, tc.target)
			}
			continue
		}
		if err == nil {
			t.Fatalf("Resolve(%s, %s, %s) succeeded", tc.principal, tc.target, tc.tool)
		}
		requireAccessError(t, err, codeNotFound)
	}

	_, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{TargetID: "unknown"}, "rdp_snapshot")
	requireAccessError(t, err, codeNotFound)

	raw := &contract.RawSSH{Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key"}
	_, err = policy.Resolve(ctx, owner("alice"), contract.TargetSelection{TargetID: "win", Raw: raw}, "ssh_execute")
	requireAccessError(t, err, codeInvalid)

	_, err = policy.Resolve(ctx, owner("alice"), contract.TargetSelection{}, "ssh_execute")
	requireAccessError(t, err, codeInvalid)

	// A profile cannot be widened by a caller-supplied target: Resolve builds
	// the returned identity from the configured profile.
	win, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{TargetID: "win"}, "rdp_snapshot")
	if err != nil {
		t.Fatal(err)
	}
	if win.CredentialRef != "win-password" || win.Host != "192.0.2.20" { // ggignore
		t.Fatalf("resolved identity = %#v", win)
	}
}

func TestSSHResolveDialBound(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()

	raw := &contract.RawSSH{
		Host:          "Shell.Example.Test.",
		Port:          0,
		Username:      "deploy",
		CredentialRef: "ssh-key",
	}
	target, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{Raw: raw}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve raw: %v", err)
	}
	if target.Host != "shell.example.test" || target.Port != 22 {
		t.Fatalf("raw target = host %q port %d", target.Host, target.Port)
	}
	if target.CredentialRef != "ssh-key" || target.Protocol != "ssh" || target.Mode != "remote" {
		t.Fatalf("raw target identity = %#v", target)
	}
	if got, want := len(target.AllowedResolvedIPs), 2; got != want {
		t.Fatalf("raw target carries %d resolved IPs, want %d", got, want)
	}

	badHosts := []*contract.RawSSH{
		{Host: "evil.test", Username: "deploy", CredentialRef: "ssh-key"},
		{Host: "example.test", Username: "deploy", CredentialRef: "ssh-key"},
		{Host: "a.example.test.evil", Username: "deploy", CredentialRef: "ssh-key"},
		{Host: "shell.example.test", Username: "deploy", CredentialRef: "win-password"},
		{Host: "shell.example.test", Username: "", CredentialRef: "ssh-key"},
		{Host: "shell.example.test", Username: "deploy", CredentialRef: "missing"},
	}
	for _, raw := range badHosts {
		_, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{Raw: raw}, "ssh_execute")
		requireAccessError(t, err, codeNotFound)
	}

	// Raw SSH needs both operator enablement and an explicit grant.
	_, err = policy.Resolve(ctx, owner("bob"), contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	requireAccessError(t, err, codeNotFound)

	rawDisabled := contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           false,
		AllowedSSHHosts:       []string{"*"},
		AllowedSSHResolvedIPs: mustAddrs("192.0.2.30"),
		Credentials: []contract.CredentialSource{{
			Ref: "ssh-key", Kind: "ssh_key", KeyFile: "/tmp/opencode/key",
		}},
		Grants: []contract.Grant{{
			Principal: "alice", Tools: []contract.ToolName{"ssh_execute"}, Credentials: []contract.CredentialRef{"ssh-key"}, RawSSH: false,
		}},
	}
	disabled, err := NewPolicy(rawDisabled)
	if err != nil {
		t.Fatal(err)
	}
	_, err = disabled.Resolve(ctx, owner("alice"), contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "u", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	requireAccessError(t, err, codeNotFound)
}

// TestRawBindingForgeryRejected proves Check re-resolves the raw endpoint and
// compares the complete canonical target. A forged protocol, mode, IP set,
// path list, tool list or port cannot ride a valid endpoint binding.
func TestRawBindingForgeryRejected(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()
	alice := owner("alice")

	target, err := policy.Resolve(ctx, alice, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve raw: %v", err)
	}
	binding := contract.Binding{Owner: alice, Target: target}
	if err := policy.Check(ctx, alice, binding, "ssh_execute"); err != nil {
		t.Fatalf("Check(canonical raw binding): %v", err)
	}

	forgeries := []struct {
		name   string
		mutate func(*contract.Target)
	}{
		{"protocol", func(t *contract.Target) { t.Protocol = "rdp" }},
		{"mode", func(t *contract.Target) { t.Mode = "local" }},
		{"resolved IPs", func(t *contract.Target) { t.AllowedResolvedIPs = mustAddrs("203.0.113.99") }},
		{"paths", func(t *contract.Target) { t.AllowedPaths = []string{"/"} }},
		{"tools", func(t *contract.Target) { t.Tools = []contract.ToolName{"ssh_execute", "rdp_snapshot"} }},
		{"combined review probe", func(t *contract.Target) {
			t.Protocol = "rdp"
			t.Mode = "local"
			t.AllowedResolvedIPs = mustAddrs("203.0.113.99")
			t.AllowedPaths = []string{"/"}
			t.Tools = []contract.ToolName{"ssh_execute", "rdp_snapshot"}
		}},
	}
	for _, tc := range forgeries {
		t.Run(tc.name, func(t *testing.T) {
			forged := binding
			forged.Target = cloneTarget(target)
			tc.mutate(&forged.Target)
			err := policy.Check(ctx, alice, forged, "ssh_execute")
			requireAccessError(t, err, codeNotFound)
		})
	}
}

// TestRawBindingFollowOnTools proves a raw binding's identity is independent
// of the tool that resolved it: the policy still authorizes every requested
// tool per call, so a raw ssh_connect binding passes Check for its follow-on
// SSH tools, and an ungranted non-local tool stays not_found.
func TestRawBindingFollowOnTools(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()
	local := owner("local")

	raw := &contract.RawSSH{Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key"}
	connect, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: raw}, "ssh_connect")
	if err != nil {
		t.Fatalf("Resolve(raw, ssh_connect): %v", err)
	}
	binding := contract.Binding{Owner: local, Target: connect}
	for _, tool := range []contract.ToolName{
		"ssh_connect", "ssh_execute", "ssh_reconnect", "ssh_output_read", "ssh_jobs_resume", "ssh_upload_begin",
	} {
		if err := policy.Check(ctx, local, binding, tool); err != nil {
			t.Fatalf("Check(raw binding resolved by ssh_connect, %s): %v", tool, err)
		}
	}

	// A binding resolved by a follow-on tool also passes Check for another
	// follow-on tool.
	execute, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: raw}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve(raw, ssh_execute): %v", err)
	}
	if err := policy.Check(ctx, local, contract.Binding{Owner: local, Target: execute}, "ssh_reconnect"); err != nil {
		t.Fatalf("Check(raw binding resolved by ssh_execute, ssh_reconnect): %v", err)
	}
	if err := policy.Check(ctx, local, contract.Binding{Owner: local, Target: execute}, "ssh_output_read"); err != nil {
		t.Fatalf("Check(raw binding resolved by ssh_execute, ssh_output_read): %v", err)
	}

	// A non-local principal is authorized per requested tool: the grant allows
	// ssh_execute only, so an SSH tool outside grant.Tools stays not_found.
	alice := owner("alice")
	aliceTarget, err := policy.Resolve(ctx, alice, contract.TargetSelection{Raw: raw}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve(alice raw, ssh_execute): %v", err)
	}
	aliceBinding := contract.Binding{Owner: alice, Target: aliceTarget}
	if err := policy.Check(ctx, alice, aliceBinding, "ssh_execute"); err != nil {
		t.Fatalf("Check(alice raw binding, ssh_execute): %v", err)
	}
	requireAccessError(t, policy.Check(ctx, alice, aliceBinding, "ssh_reconnect"), codeNotFound)
	requireAccessError(t, policy.Check(ctx, alice, aliceBinding, "ssh_output_read"), codeNotFound)
}

// TestNewPolicyRevalidatesNamedSSHPolicy proves a directly constructed policy
// cannot register a named SSH target that the operator SSH host or resolved-IP
// policy would reject.
func TestWildcardSSHResolvedIPPolicy(t *testing.T) {
	ctx := context.Background()
	local := owner("local")
	cred := []contract.CredentialSource{{Ref: "ssh-key", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"}}
	policy, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowAnySSHResolvedIP: true,
		Credentials:           cred,
	})
	if err != nil {
		t.Fatalf("NewPolicy(wildcard raw SSH): %v", err)
	}

	for _, host := range []string{"any.example.test", "203.0.113.10", "2001:db8::9"} {
		target, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
			Host: host, Username: "deploy", CredentialRef: "ssh-key",
		}}, "ssh_execute")
		if err != nil {
			t.Fatalf("Resolve wildcard raw %q: %v", host, err)
		}
		if !target.AllowAnyResolvedIP || len(target.AllowedResolvedIPs) != 0 {
			t.Fatalf("raw target %q wildcard state = flag %v list %v", host, target.AllowAnyResolvedIP, target.AllowedResolvedIPs)
		}
		binding := contract.Binding{Owner: local, Target: target}
		if err := policy.Check(ctx, local, binding, "ssh_execute"); err != nil {
			t.Fatalf("Check(wildcard raw binding %q): %v", host, err)
		}
		if _, err := policy.Credential(ctx, local, target); err != nil {
			t.Fatalf("Credential(wildcard raw %q): %v", host, err)
		}
		stripped := binding
		stripped.Target = cloneTarget(target)
		stripped.Target.AllowAnyResolvedIP = false
		requireAccessError(t, policy.Check(ctx, local, stripped, "ssh_execute"), codeNotFound)
		_, err = policy.Credential(ctx, local, stripped.Target)
		requireAccessError(t, err, codeNotFound)
	}

	exactPolicy, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowedSSHResolvedIPs: mustAddrs("192.0.2.30"),
		Credentials:           cred,
	})
	if err != nil {
		t.Fatal(err)
	}
	exactTarget, err := exactPolicy.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	if err != nil {
		t.Fatal(err)
	}
	if exactTarget.AllowAnyResolvedIP {
		t.Fatal("exact policy produced a wildcard target")
	}
	added := contract.Binding{Owner: local, Target: cloneTarget(exactTarget)}
	added.Target.AllowAnyResolvedIP = true
	requireAccessError(t, exactPolicy.Check(ctx, local, added, "ssh_execute"), codeNotFound)
	_, err = exactPolicy.Credential(ctx, local, added.Target)
	requireAccessError(t, err, codeNotFound)
	_, err = exactPolicy.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "203.0.113.10", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	requireAccessError(t, err, codeNotFound)
}

func TestNamedSSHWildcardPolicy(t *testing.T) {
	cred := []contract.CredentialSource{{Ref: "c", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"}}
	policy := func(allowAny bool, host string, targetAllowAny bool, resolved []netip.Addr) contract.AccessPolicy {
		opts := contract.AccessPolicy{
			LocalPrincipal:        "local",
			AllowedSSHHosts:       []string{"*"},
			AllowAnySSHResolvedIP: allowAny,
			Credentials:           cred,
			Targets: []contract.Target{{
				ID: "t", Protocol: "ssh", Mode: "remote",
				Host: host, Port: 22, Username: "u", CredentialRef: "c",
				AllowedResolvedIPs: resolved, AllowAnyResolvedIP: targetAllowAny,
				Tools: []contract.ToolName{"ssh_execute"},
			}},
		}
		if !allowAny {
			opts.AllowedSSHResolvedIPs = mustAddrs("192.0.2.30")
		}
		return opts
	}
	if _, err := NewPolicy(policy(true, "203.0.113.10", true, nil)); err != nil {
		t.Fatalf("NewPolicy(wildcard IP-literal named target): %v", err)
	}
	if _, err := NewPolicy(policy(true, "shell.example.test", true, nil)); err != nil {
		t.Fatalf("NewPolicy(wildcard named target): %v", err)
	}
	if _, err := NewPolicy(policy(true, "shell.example.test", false, mustAddrs("203.0.113.99"))); err != nil {
		t.Fatalf("NewPolicy(wildcard global with exact narrowing target): %v", err)
	}
	if _, err := NewPolicy(policy(true, "203.0.113.10", false, mustAddrs("203.0.113.10"))); err != nil {
		t.Fatalf("NewPolicy(wildcard global with exact IP target): %v", err)
	}

	widened := policy(false, "shell.example.test", true, nil)
	if _, err := NewPolicy(widened); err == nil || !strings.Contains(err.Error(), "widens") {
		t.Fatalf("target wildcard under exact global: err = %v, want widening error", err)
	}
	mixedPolicy := policy(true, "shell.example.test", true, nil)
	mixedPolicy.AllowedSSHResolvedIPs = mustAddrs("192.0.2.30")
	if _, err := NewPolicy(mixedPolicy); err == nil {
		t.Fatal("NewPolicy accepted global wildcard with exact addresses")
	}
	if _, err := NewPolicy(policy(true, "shell.example.test", true, mustAddrs("192.0.2.30"))); err == nil {
		t.Fatal("NewPolicy accepted a target mixing wildcard and exact addresses")
	}
	if _, err := NewPolicy(policy(true, "shell.example.test", false, nil)); err == nil {
		t.Fatal("NewPolicy accepted a named target without a resolved-IP set")
	}
	if _, err := NewPolicy(policy(false, "shell.example.test", false, mustAddrs("203.0.113.99"))); err == nil {
		t.Fatal("NewPolicy accepted exact target widening under exact global")
	}
	if _, err := NewPolicy(policy(true, "203.0.113.11", false, mustAddrs("203.0.113.10"))); err == nil {
		t.Fatal("NewPolicy accepted an IP-literal target host outside its narrowed resolved-IP set")
	}
}

func TestNamedWildcardSSHProfileResolveCheckCredential(t *testing.T) {
	ctx := context.Background()
	local := owner("local")
	policy, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowedSSHHosts:       []string{"*.example.test"},
		AllowAnySSHResolvedIP: true,
		Credentials:           []contract.CredentialSource{{Ref: "c", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"}},
		Targets: []contract.Target{
			{
				ID: "wild", Protocol: "ssh", Mode: "remote", Host: "any.example.test", Port: 22,
				Username: "u", CredentialRef: "c", AllowAnyResolvedIP: true,
				Tools: []contract.ToolName{"ssh_execute"},
			},
			{
				ID: "narrow", Protocol: "ssh", Mode: "remote", Host: "shell.example.test", Port: 22,
				Username: "u", CredentialRef: "c", AllowedResolvedIPs: mustAddrs("192.0.2.10"),
				Tools: []contract.ToolName{"ssh_execute"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}

	wild, err := policy.Resolve(ctx, local, contract.TargetSelection{TargetID: "wild"}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve named wildcard profile: %v", err)
	}
	if !wild.AllowAnyResolvedIP || len(wild.AllowedResolvedIPs) != 0 {
		t.Fatalf("resolved wildcard target = flag %v list %v", wild.AllowAnyResolvedIP, wild.AllowedResolvedIPs)
	}
	wildBinding := contract.Binding{Owner: local, TargetID: wild.ID, Target: wild}
	if err := policy.Check(ctx, local, wildBinding, "ssh_execute"); err != nil {
		t.Fatalf("Check(named wildcard binding): %v", err)
	}
	cred, err := policy.Credential(ctx, local, wild)
	if err != nil || cred.Ref != "c" {
		t.Fatalf("Credential(named wildcard): %q, %v", cred.Ref, err)
	}
	flipped := wildBinding
	flipped.Target = cloneTarget(wild)
	flipped.Target.AllowAnyResolvedIP = false
	requireAccessError(t, policy.Check(ctx, local, flipped, "ssh_execute"), codeNotFound)
	_, err = policy.Credential(ctx, local, flipped.Target)
	requireAccessError(t, err, codeNotFound)

	narrow, err := policy.Resolve(ctx, local, contract.TargetSelection{TargetID: "narrow"}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve narrowed named profile: %v", err)
	}
	if narrow.AllowAnyResolvedIP || len(narrow.AllowedResolvedIPs) != 1 || narrow.AllowedResolvedIPs[0].String() != "192.0.2.10" {
		t.Fatalf("resolved narrowed target = flag %v list %v", narrow.AllowAnyResolvedIP, narrow.AllowedResolvedIPs)
	}
	narrowBinding := contract.Binding{Owner: local, TargetID: narrow.ID, Target: narrow}
	if err := policy.Check(ctx, local, narrowBinding, "ssh_execute"); err != nil {
		t.Fatalf("Check(named narrowed binding): %v", err)
	}
	if _, err := policy.Credential(ctx, local, narrow); err != nil {
		t.Fatalf("Credential(named narrowed): %v", err)
	}
	added := narrowBinding
	added.Target = cloneTarget(narrow)
	added.Target.AllowAnyResolvedIP = true
	requireAccessError(t, policy.Check(ctx, local, added, "ssh_execute"), codeNotFound)
	widenedList := narrowBinding
	widenedList.Target = cloneTarget(narrow)
	widenedList.Target.AllowedResolvedIPs = mustAddrs("203.0.113.10")
	requireAccessError(t, policy.Check(ctx, local, widenedList, "ssh_execute"), codeNotFound)
}

func TestRawCredentialResolvedIPListDefense(t *testing.T) {
	ctx := context.Background()
	local := owner("local")
	cred := []contract.CredentialSource{{Ref: "c", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"}}
	wildcard, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowAnySSHResolvedIP: true,
		Credentials:           cred,
	})
	if err != nil {
		t.Fatal(err)
	}
	wildTarget, err := wildcard.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "deploy", CredentialRef: "c",
	}}, "ssh_execute")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wildcard.Credential(ctx, local, wildTarget); err != nil {
		t.Fatalf("Credential(wildcard raw): %v", err)
	}
	withList := cloneTarget(wildTarget)
	withList.AllowedResolvedIPs = mustAddrs("192.0.2.30")
	_, err = wildcard.Credential(ctx, local, withList)
	requireAccessError(t, err, codeNotFound)

	exact, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowedSSHResolvedIPs: mustAddrs("192.0.2.30", "198.51.100.7"),
		Credentials:           cred,
	})
	if err != nil {
		t.Fatal(err)
	}
	exactTarget, err := exact.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "deploy", CredentialRef: "c",
	}}, "ssh_execute")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exact.Credential(ctx, local, exactTarget); err != nil {
		t.Fatalf("Credential(exact raw): %v", err)
	}
	for _, list := range [][]netip.Addr{mustAddrs("192.0.2.30"), mustAddrs("198.51.100.7", "192.0.2.30"), nil} {
		forged := cloneTarget(exactTarget)
		forged.AllowedResolvedIPs = list
		_, err = exact.Credential(ctx, local, forged)
		requireAccessError(t, err, codeNotFound)
	}
}

func TestRawSSHTrustPolicyPropagation(t *testing.T) {
	ctx := context.Background()
	local := owner("local")
	cred := []contract.CredentialSource{{Ref: "c", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"}}
	trust := contract.TrustPolicy{KnownHostsFile: "/etc/sallyport/known_hosts", PendingTrustFile: "/etc/sallyport/pending_trust"}
	policy, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowAnySSHResolvedIP: true,
		SSHKnownHostsFile:     trust.KnownHostsFile,
		SSHPendingTrustFile:   trust.PendingTrustFile,
		Credentials:           cred,
	})
	if err != nil {
		t.Fatalf("NewPolicy(raw SSH trust): %v", err)
	}
	target, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "deploy", CredentialRef: "c",
	}}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve raw: %v", err)
	}
	if target.Trust != trust {
		t.Fatalf("raw target trust = %#v, want %#v", target.Trust, trust)
	}
	canonical := contract.Binding{Owner: local, Target: target}
	if err := policy.Check(ctx, local, canonical, "ssh_execute"); err != nil {
		t.Fatalf("Check(canonical raw binding): %v", err)
	}
	if _, err := policy.Credential(ctx, local, target); err != nil {
		t.Fatalf("Credential(canonical raw target): %v", err)
	}
	forgeries := []struct {
		name   string
		mutate func(*contract.Target)
	}{
		{"known_hosts", func(t *contract.Target) { t.Trust.KnownHostsFile = "/tmp/forged_known_hosts" }},
		{"pending_trust", func(t *contract.Target) { t.Trust.PendingTrustFile = "/tmp/forged_pending_trust" }},
		{"empty trust", func(t *contract.Target) { t.Trust = contract.TrustPolicy{} }},
	}
	for _, tc := range forgeries {
		t.Run(tc.name, func(t *testing.T) {
			forged := canonical
			forged.Target = cloneTarget(target)
			tc.mutate(&forged.Target)
			requireAccessError(t, policy.Check(ctx, local, forged, "ssh_execute"), codeNotFound)
			_, err := policy.Credential(ctx, local, forged.Target)
			requireAccessError(t, err, codeNotFound)
		})
	}

	plain, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowAnySSHResolvedIP: true,
		Credentials:           cred,
	})
	if err != nil {
		t.Fatal(err)
	}
	plainTarget, err := plain.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "any.example.test", Username: "deploy", CredentialRef: "c",
	}}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve raw without SSH trust files: %v", err)
	}
	if plainTarget.Trust != (contract.TrustPolicy{}) {
		t.Fatalf("raw target trust without ssh.known_hosts_file = %#v, want empty", plainTarget.Trust)
	}

	namedTrust := contract.TrustPolicy{KnownHostsFile: "/profiles/known_hosts", PendingTrustFile: "/profiles/pending_trust"}
	named, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowedSSHHosts:       []string{"*"},
		AllowAnySSHResolvedIP: true,
		SSHKnownHostsFile:     trust.KnownHostsFile,
		SSHPendingTrustFile:   trust.PendingTrustFile,
		Credentials:           cred,
		Targets: []contract.Target{{
			ID: "named", Protocol: "ssh", Mode: "remote", Host: "shell.example.test", Port: 22,
			Username: "u", CredentialRef: "c", AllowAnyResolvedIP: true,
			Tools: []contract.ToolName{"ssh_execute"}, Trust: namedTrust,
		}},
	})
	if err != nil {
		t.Fatalf("NewPolicy(named SSH trust): %v", err)
	}
	namedTarget, err := named.Resolve(ctx, local, contract.TargetSelection{TargetID: "named"}, "ssh_execute")
	if err != nil {
		t.Fatalf("Resolve named: %v", err)
	}
	if namedTarget.Trust != namedTrust {
		t.Fatalf("named target trust = %#v, want %#v", namedTarget.Trust, namedTrust)
	}
	namedForged := namedTarget
	namedForged.Trust.KnownHostsFile = trust.KnownHostsFile
	requireAccessError(t, named.Check(ctx, local, contract.Binding{Owner: local, TargetID: namedTarget.ID, Target: namedForged}, "ssh_execute"), codeNotFound)
	_, err = named.Credential(ctx, local, namedForged)
	requireAccessError(t, err, codeNotFound)
}

func TestNonSSHTargetsRejectWildcardResolvedIPs(t *testing.T) {
	remote := contract.AccessPolicy{
		LocalPrincipal: "local",
		Credentials:    []contract.CredentialSource{{Ref: "c", Kind: "rdp_password", PasswordFile: "/tmp/opencode/p"}},
		Targets: []contract.Target{{
			ID: "win", Protocol: "rdp", Mode: "remote", Host: "192.0.2.20", Port: 3389,
			Username: "a", CredentialRef: "c", AllowAnyResolvedIP: true,
			Tools: []contract.ToolName{"rdp_snapshot"},
		}},
	}
	if _, err := NewPolicy(remote); err == nil {
		t.Fatal("NewPolicy accepted the wildcard resolved-IP flag on a remote RDP target")
	}
	local := contract.AccessPolicy{
		LocalPrincipal: "local",
		Targets: []contract.Target{{
			ID: "desk", Protocol: "rdp", Mode: "local", AllowAnyResolvedIP: true,
			Tools: []contract.ToolName{"rdp_snapshot"},
		}},
	}
	if _, err := NewPolicy(local); err == nil {
		t.Fatal("NewPolicy accepted the wildcard resolved-IP flag on a local RDP target")
	}
	plainLocal := contract.AccessPolicy{
		LocalPrincipal: "local",
		Targets: []contract.Target{{
			ID: "desk", Protocol: "rdp", Mode: "local",
			Tools: []contract.ToolName{"rdp_snapshot"},
		}},
	}
	if _, err := NewPolicy(plainLocal); err != nil {
		t.Fatalf("NewPolicy(plain local target): %v", err)
	}
}

func TestNewPolicyRevalidatesNamedSSHPolicy(t *testing.T) {
	policy := func(host string, resolved []netip.Addr) contract.AccessPolicy {
		return contract.AccessPolicy{
			LocalPrincipal:        "local",
			AllowedSSHHosts:       []string{"*.example.test"},
			AllowedSSHResolvedIPs: mustAddrs("192.0.2.30"),
			Credentials: []contract.CredentialSource{{
				Ref: "c", Kind: "ssh_key", KeyFile: "/tmp/opencode/key",
			}},
			Targets: []contract.Target{{
				ID: "t", Protocol: "ssh", Mode: "remote",
				Host: host, Port: 22, Username: "u", CredentialRef: "c",
				AllowedResolvedIPs: resolved, Tools: []contract.ToolName{"ssh_execute"},
			}},
		}
	}
	if _, err := NewPolicy(policy("shell.example.test", mustAddrs("192.0.2.30"))); err != nil {
		t.Fatalf("NewPolicy(valid named SSH target): %v", err)
	}

	for _, tc := range []struct {
		name string
		opts contract.AccessPolicy
	}{
		{"host outside the pattern policy", policy("evil.test", mustAddrs("192.0.2.30"))},
		{"IP host outside the resolved-IP policy", policy("203.0.113.99", mustAddrs("192.0.2.30"))},
		{"empty resolved-IP subset", policy("shell.example.test", nil)},
		{"resolved IP widening", policy("shell.example.test", mustAddrs("203.0.113.99"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewPolicy(tc.opts); err == nil {
				t.Fatal("NewPolicy accepted a named SSH target outside the SSH policy")
			}
		})
	}
}

func TestCredentialAuthorizationBeforeRead(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()

	win := targetByID(t, policy, "win")
	cred, err := policy.Credential(ctx, owner("alice"), win)
	if err != nil {
		t.Fatalf("Credential(win): %v", err)
	}
	if cred.Ref != "win-password" || cred.Kind != "rdp_password" || !strings.HasSuffix(cred.PasswordFile, filepath.Join("secrets", "win.pass")) {
		t.Fatalf("credential = %#v", cred)
	}

	linux := targetByID(t, policy, "linux")
	cred, err = policy.Credential(ctx, owner("bob"), linux)
	requireAccessError(t, err, codeNotFound)
	if cred.Ref != "" {
		t.Fatalf("unauthorized credential returned: %#v", cred)
	}

	forged := win
	forged.CredentialRef = "ssh-key"
	_, err = policy.Credential(ctx, owner("alice"), forged)
	requireAccessError(t, err, codeNotFound)

	unknown := win
	unknown.ID = "unknown"
	_, err = policy.Credential(ctx, owner("alice"), unknown)
	requireAccessError(t, err, codeNotFound)

	localPolicy := fixturePolicy(t, "standalone-local.toml")
	localTarget := localPolicy.opts.Targets[0]
	_, err = localPolicy.Credential(ctx, owner("local"), localTarget)
	requireAccessError(t, err, codeUnauthorized)

	// A credential may not be selected for a principal that is not granted it,
	// even when the target itself is granted.
	partial, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal: "local",
		Targets:        []contract.Target{win},
		Credentials:    policy.opts.Credentials,
		Grants: []contract.Grant{{
			Principal: "bob", Targets: []contract.TargetID{"win"}, Tools: []contract.ToolName{"rdp_snapshot"},
			Credentials: []contract.CredentialRef{"ssh-key"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = partial.Credential(ctx, owner("bob"), win)
	requireAccessError(t, err, codeUnauthorized)
}

func TestEveryHandleCrossBoundary(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()
	alice := owner("alice")
	win, err := policy.Resolve(ctx, alice, contract.TargetSelection{TargetID: "win"}, "rdp_snapshot")
	if err != nil {
		t.Fatal(err)
	}
	binding := contract.Binding{
		Owner:    alice,
		TargetID: "win",
		Target:   win,
	}
	if err := policy.Check(ctx, alice, binding, "rdp_snapshot"); err != nil {
		t.Fatalf("Check(owner binding): %v", err)
	}

	cases := []struct {
		name    string
		owner   contract.Owner
		binding contract.Binding
		tool    contract.ToolName
	}{
		{"foreign principal", owner("bob"), binding, "rdp_snapshot"},
		{"foreign generation", contract.Owner{Principal: "alice", ServerGeneration: testServerGenOther}, binding, "rdp_snapshot"},
		{"empty generation", contract.Owner{Principal: "alice"}, contract.Binding{Owner: contract.Owner{Principal: "alice"}, TargetID: "win", Target: win}, "rdp_snapshot"},
		{"forged host", alice, withTarget(binding, func(target *contract.Target) { target.Host = "evil.test" }), "rdp_snapshot"},
		{"forged credential", alice, withTarget(binding, func(target *contract.Target) { target.CredentialRef = "ssh-key" }), "rdp_snapshot"},
		{"forged target id", alice, withTarget(binding, func(target *contract.Target) { target.ID = "linux" }), "rdp_snapshot"},
		{"ungranted tool", alice, binding, "ssh_execute"},
		{"empty target id", alice, contract.Binding{Owner: alice, Target: win}, "rdp_snapshot"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := policy.Check(ctx, tc.owner, tc.binding, tc.tool)
			requireAccessError(t, err, codeNotFound)
		})
	}

	// A raw binding is revalidated against the current host/credential policy.
	rawTarget, err := policy.Resolve(ctx, alice, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	if err != nil {
		t.Fatal(err)
	}
	rawBinding := contract.Binding{Owner: alice, Target: rawTarget}
	if err := policy.Check(ctx, alice, rawBinding, "ssh_execute"); err != nil {
		t.Fatalf("Check(raw): %v", err)
	}
	forgedRaw := rawTarget
	forgedRaw.Host = "evil.test"
	requireAccessError(t, policy.Check(ctx, alice, contract.Binding{Owner: alice, Target: forgedRaw}, "ssh_execute"), codeNotFound)
}

func withTarget(binding contract.Binding, mutate func(*contract.Target)) contract.Binding {
	mutate(&binding.Target)
	return binding
}

func TestLocalRawSSHAuthorization(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()
	local := owner("local")

	raw := &contract.RawSSH{Host: "Shell.Example.Test.", Username: "deploy", CredentialRef: "ssh-key"}
	target, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: raw}, "ssh_execute")
	if err != nil {
		t.Fatalf("local raw resolve: %v", err)
	}
	if target.Protocol != "ssh" || target.Mode != "remote" || target.Host != "shell.example.test" || target.Port != 22 {
		t.Fatalf("local raw target = %#v", target)
	}
	credential, err := policy.Credential(ctx, local, target)
	if err != nil {
		t.Fatalf("local raw credential: %v", err)
	}
	if credential.Ref != "ssh-key" || credential.Kind != "ssh_key" {
		t.Fatalf("local raw credential = %#v", credential)
	}

	// The raw endpoint is SSH-only: an RDP tool or RDP credential is foreign.
	if _, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: raw}, "rdp_snapshot"); err == nil {
		t.Fatal("RDP tool selected a raw SSH endpoint")
	} else {
		requireAccessError(t, err, codeNotFound)
	}
	if _, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "shell.example.test", Username: "deploy", CredentialRef: "win-password",
	}}, "ssh_execute"); err == nil {
		t.Fatal("RDP credential authenticated a raw SSH endpoint")
	} else {
		requireAccessError(t, err, codeNotFound)
	}
	for _, bad := range []*contract.RawSSH{
		{Host: "evil.test", Username: "deploy", CredentialRef: "ssh-key"},
		{Host: "example.test", Username: "deploy", CredentialRef: "ssh-key"},
		{Host: "shell.example.test", Username: "", CredentialRef: "ssh-key"},
		{Host: "shell.example.test", Username: "de\nploy", CredentialRef: "ssh-key"},
		{Host: "shell.example.test", Username: "deploy", CredentialRef: "missing"},
	} {
		_, err := policy.Resolve(ctx, local, contract.TargetSelection{Raw: bad}, "ssh_execute")
		requireAccessError(t, err, codeNotFound)
	}

	// Operator disablement alone rejects every principal, including local.
	disabled, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           false,
		AllowedSSHHosts:       []string{"*"},
		AllowedSSHResolvedIPs: mustAddrs("192.0.2.30"),
		Credentials: []contract.CredentialSource{{
			Ref: "ssh-key", Kind: "ssh_key", KeyFile: "/tmp/opencode/key",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = disabled.Resolve(ctx, local, contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key",
	}}, "ssh_execute")
	requireAccessError(t, err, codeNotFound)
}

func TestRawSSHProtocolConsistency(t *testing.T) {
	policy, err := NewPolicy(contract.AccessPolicy{
		LocalPrincipal:        "local",
		AllowRawSSH:           true,
		AllowedSSHHosts:       []string{"*"},
		AllowedSSHResolvedIPs: mustAddrs("192.0.2.30"),
		Credentials: []contract.CredentialSource{
			{Ref: "ssh-key", Kind: "ssh_key", KeyFile: "/tmp/opencode/key"},
			{Ref: "rdp-pass", Kind: "rdp_password", PasswordFile: "/tmp/opencode/pass"},
		},
		Grants: []contract.Grant{{
			Principal: "alice", RawSSH: true,
			Tools:       []contract.ToolName{"ssh_execute", "rdp_snapshot"},
			Credentials: []contract.CredentialRef{"ssh-key"},
		}},
		Targets: []contract.Target{{
			ID: "win", Protocol: "rdp", Mode: "remote", Host: "192.0.2.20", Port: 3389,
			Username: "administrator", CredentialRef: "rdp-pass",
			Tools: []contract.ToolName{"ssh_execute", "rdp_snapshot"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	raw := &contract.RawSSH{Host: "shell.example.test", Username: "deploy", CredentialRef: "ssh-key"}
	if _, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{Raw: raw}, "rdp_snapshot"); err == nil {
		t.Fatal("a mixed grant authorized an RDP tool on a raw endpoint")
	} else {
		requireAccessError(t, err, codeNotFound)
	}
	if _, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{Raw: raw}, "ssh_execute"); err != nil {
		t.Fatalf("ssh tool on raw endpoint: %v", err)
	}

	// Listing never advertises a tool from the other protocol.
	page, err := policy.Targets(ctx, owner("local"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || !equalTools(page.Items[0].Capabilities, []contract.ToolName{"rdp_snapshot"}) {
		t.Fatalf("capabilities = %#v", page.Items)
	}
}

func TestPolicyRevocation(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()
	alice := owner("alice")
	win := targetByID(t, policy, "win")

	if err := policy.Revoke(ctx, "alice"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := policy.Revoke(ctx, "alice"); err != nil {
		t.Fatalf("idempotent Revoke: %v", err)
	}
	_, err := policy.Resolve(ctx, alice, contract.TargetSelection{TargetID: "win"}, "rdp_snapshot")
	requireAccessError(t, err, codeNotFound)
	_, err = policy.Credential(ctx, alice, win)
	requireAccessError(t, err, codeNotFound)
	err = policy.Check(ctx, alice, contract.Binding{Owner: alice, TargetID: "win", Target: win}, "rdp_snapshot")
	requireAccessError(t, err, codeNotFound)
	_, err = policy.Targets(ctx, alice, contract.ListQuery{})
	requireAccessError(t, err, codeNotFound)

	// Revocation is principal-scoped and does not alter the immutable snapshot.
	if _, err := policy.Resolve(ctx, owner("bob"), contract.TargetSelection{TargetID: "win"}, "rdp_snapshot"); err != nil {
		t.Fatalf("bob lost access: %v", err)
	}
	if _, err := policy.Resolve(ctx, owner("local"), contract.TargetSelection{TargetID: "win"}, "rdp_snapshot"); err != nil {
		t.Fatalf("local lost access: %v", err)
	}
	fresh, err := NewPolicy(policy.opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Resolve(ctx, alice, contract.TargetSelection{TargetID: "win"}, "rdp_snapshot"); err != nil {
		t.Fatalf("fresh policy inherited revocation: %v", err)
	}
	requireAccessError(t, policy.Revoke(ctx, ""), codeInvalid)
}

func TestTargetsListingAndPagination(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx := context.Background()

	page, err := policy.Targets(ctx, owner("alice"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := targetIDs(page.Items), []contract.TargetID{"linux", "win"}; !equalIDs(got, want) {
		t.Fatalf("alice targets = %#v, want %#v", got, want)
	}
	page, err = policy.Targets(ctx, owner("bob"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := targetIDs(page.Items), []contract.TargetID{"win"}; !equalIDs(got, want) {
		t.Fatalf("bob targets = %#v, want %#v", got, want)
	}
	page, err = policy.Targets(ctx, owner("local"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := targetIDs(page.Items), []contract.TargetID{"linux", "win"}; !equalIDs(got, want) {
		t.Fatalf("local targets = %#v, want %#v", got, want)
	}

	first, err := policy.Targets(ctx, owner("alice"), contract.ListQuery{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 1 || first.Items[0].ID != "linux" || first.NextCursor == "" {
		t.Fatalf("first page = %#v", first)
	}
	if first.Limit != 1 {
		t.Fatalf("page limit = %d", first.Limit)
	}
	second, err := policy.Targets(ctx, owner("alice"), contract.ListQuery{Limit: 1, Cursor: first.NextCursor})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Items[0].ID != "win" || second.NextCursor != "" {
		t.Fatalf("second page = %#v", second)
	}
	_, err = policy.Targets(ctx, owner("alice"), contract.ListQuery{Cursor: "missing"})
	requireAccessError(t, err, codeNotFound)
	_, err = policy.Targets(ctx, owner("alice"), contract.ListQuery{Limit: -1})
	requireAccessError(t, err, codeInvalid)
	_, err = policy.Targets(ctx, owner("alice"), contract.ListQuery{Limit: 1001})
	requireAccessError(t, err, codeInvalid)

	// Listing exposes only safe metadata and returns independent capability slices.
	first.Items[0].Capabilities[0] = "mutated"
	again, err := policy.Targets(ctx, owner("alice"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range again.Items {
		if len(item.Capabilities) > 0 && item.Capabilities[0] == "mutated" {
			t.Fatal("Targets returned shared capability state")
		}
	}

	localPolicy := fixturePolicy(t, "standalone-local.toml")
	localPage, err := localPolicy.Targets(ctx, owner("local"), contract.ListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(localPage.Items) != 1 || localPage.Items[0].Mode != "local" {
		t.Fatalf("local page = %#v", localPage)
	}
}

func TestNewPolicyDefensiveCopyAndValidation(t *testing.T) {
	base := contract.AccessPolicy{
		LocalPrincipal: "local",
		Targets: []contract.Target{{
			ID: "win", Protocol: "rdp", Mode: "remote", Host: "192.0.2.20", Port: 3389,
			Username: "administrator", CredentialRef: "c",
			Tools: []contract.ToolName{"rdp_snapshot"},
		}},
		Credentials: []contract.CredentialSource{{
			Ref: "c", Kind: "rdp_password", PasswordFile: "/tmp/opencode/pass",
		}},
		Grants: []contract.Grant{{
			Principal: "alice", Targets: []contract.TargetID{"win"},
			Tools: []contract.ToolName{"rdp_snapshot"}, Credentials: []contract.CredentialRef{"c"},
		}},
	}
	policy, err := NewPolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	base.Targets[0].Tools[0] = "mutated"
	base.Targets[0].Host = "evil.test"
	base.Grants[0].Targets[0] = "mutated"
	base.Credentials[0].PasswordFile = "/tmp/opencode/mutated"
	target, err := policy.Resolve(context.Background(), owner("alice"), contract.TargetSelection{TargetID: "win"}, "rdp_snapshot")
	if err != nil {
		t.Fatal(err)
	}
	if target.Host != "192.0.2.20" || target.Tools[0] != "rdp_snapshot" {
		t.Fatalf("NewPolicy did not copy target: %#v", target)
	}
	cred, err := policy.Credential(context.Background(), owner("alice"), target)
	if err != nil {
		t.Fatal(err)
	}
	if cred.PasswordFile != "/tmp/opencode/pass" {
		t.Fatalf("NewPolicy did not copy credential: %#v", cred)
	}

	invalid := []contract.AccessPolicy{}
	_ = invalid

	bad := []contract.AccessPolicy{
		{LocalPrincipal: ""},
		{LocalPrincipal: "local", Targets: []contract.Target{
			{ID: "x", Protocol: "rdp", Mode: "remote", Host: "h", Username: "u", CredentialRef: "c"},
			{ID: "x", Protocol: "rdp", Mode: "remote", Host: "h", Username: "u", CredentialRef: "c"},
		}},
		{LocalPrincipal: "local", Targets: []contract.Target{{ID: "x", Protocol: "rdp", Mode: "remote", Username: "u", CredentialRef: "c"}}},
		{LocalPrincipal: "local", Targets: []contract.Target{{ID: "x", Protocol: "rdp", Mode: "local", Host: "h"}}},
		{LocalPrincipal: "local", Targets: []contract.Target{{ID: "x", Protocol: "rdp", Mode: "remote", Host: "h", Username: "u", CredentialRef: "missing"}}},
		{LocalPrincipal: "local", Grants: []contract.Grant{{Principal: "alice", Targets: []contract.TargetID{"missing"}}}},
		{LocalPrincipal: "local", Grants: []contract.Grant{{Principal: "alice", Credentials: []contract.CredentialRef{"missing"}}}},
		{LocalPrincipal: "local", AllowRawSSH: true},
		{LocalPrincipal: "local", Grants: []contract.Grant{{Principal: "local"}}},
		{LocalPrincipal: "local", Credentials: []contract.CredentialSource{{Ref: "c", Kind: "token"}}},
	}
	for i, candidate := range bad {
		if _, err := NewPolicy(candidate); err == nil {
			t.Fatalf("invalid policy %d accepted", i)
		}
	}
}

func TestPolicyContextCancellation(t *testing.T) {
	policy := fixturePolicy(t, "integrated.toml")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := policy.Resolve(ctx, owner("alice"), contract.TargetSelection{TargetID: "win"}, "rdp_snapshot")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Resolve error = %v, want context.Canceled", err)
	}
	_, err = policy.Targets(ctx, owner("alice"), contract.ListQuery{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Targets error = %v, want context.Canceled", err)
	}
}

func targetIDs(items []contract.TargetInfo) []contract.TargetID {
	out := make([]contract.TargetID, 0, len(items))
	for _, item := range items {
		out = append(out, item.ID)
	}
	return out
}

func mustAddrs(values ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParseAddr(value))
	}
	return out
}

func equalIDs(a, b []contract.TargetID) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalTools(a, b []contract.ToolName) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
