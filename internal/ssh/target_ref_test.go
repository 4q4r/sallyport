package ssh

import (
	"context"
	"os"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// checkedBindings copies the bindings the authorizer revalidated.
func (f *fixture) checkedBindings() []contract.Binding {
	f.t.Helper()
	f.auth.mu.Lock()
	defer f.auth.mu.Unlock()
	return append([]contract.Binding(nil), f.auth.checks...)
}

// TestConnectAssignsTargetRefToConfiguredProfile proves the IF-1 issued
// target reference is installed by the owning manager. The access policy
// returns the configured profile identity with an empty Ref, so a configured
// SSH target must still resolve with a 32-hex server-issued reference that
// agrees with the accepted binding.
func TestConnectAssignsTargetRefToConfiguredProfile(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.target.Ref = "" })
	info := f.connect()
	if info.Binding.TargetID != f.target.ID {
		t.Fatalf("target_id = %q, want the configured profile %q", info.Binding.TargetID, f.target.ID)
	}
	if !opaque(string(info.Binding.TargetRef)) {
		t.Fatalf("target_ref = %q, want a 32-hex issued id", info.Binding.TargetRef)
	}
	checks := f.checkedBindings()
	if len(checks) != 1 {
		t.Fatalf("authorization checks = %d, want 1", len(checks))
	}
	if checks[0].TargetRef != info.Binding.TargetRef || checks[0].Target.Ref != info.Binding.TargetRef {
		t.Fatalf("binding refs disagree: binding=%q target=%q public=%q",
			checks[0].TargetRef, checks[0].Target.Ref, info.Binding.TargetRef)
	}
}

// TestConnectAssignsTargetRefToRawEndpoint proves raw selections also receive
// a server-issued reference while remaining distinct from a registered
// TargetID, per IF-1 ("Raw endpoint Ref is allocated server-side and is not a
// registered TargetID") and CP A3 (the server assigns target_ref to raw-SSH
// endpoints too).
func TestConnectAssignsTargetRefToRawEndpoint(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.target.ID = ""
		f.target.Ref = ""
		f.target.Host = "raw.example.test"
		f.target.Port = 2222
	})
	info, err := f.mgr.Connect(context.Background(), f.call(), contract.TargetSelection{Raw: &contract.RawSSH{
		Host:          "raw.example.test",
		Port:          2222,
		Username:      fixtureUser,
		CredentialRef: "cred-1",
	}})
	if err != nil {
		t.Fatalf("raw Connect: %v", err)
	}
	if info.Binding.TargetID != "" {
		t.Fatalf("raw target_id = %q, want empty", info.Binding.TargetID)
	}
	if !opaque(string(info.Binding.TargetRef)) {
		t.Fatalf("raw target_ref = %q, want a 32-hex issued id", info.Binding.TargetRef)
	}
	checks := f.checkedBindings()
	if len(checks) != 1 || checks[0].TargetRef != info.Binding.TargetRef || checks[0].Target.Ref != info.Binding.TargetRef {
		t.Fatalf("raw binding refs disagree: %+v public=%q", checks, info.Binding.TargetRef)
	}
}

// TestConfiguredTargetWithoutProfileIDFailsClosed pins the configured-profile
// discriminator in validateTarget: a selection that names a registered profile
// must be rejected when the authorizer returns that target without its
// registered ID, even though the manager had installed a fresh issued ref. The
// rejection happens before any authorization check, credential, DNS, dial or
// trust work, so the guard stays fail-closed defense in depth behind the
// policy lookup.
func TestConfiguredTargetWithoutProfileIDFailsClosed(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.target.ID = ""
		f.target.Ref = ""
		f.seedTrust = false
	})
	_, err := f.mgr.Connect(context.Background(), f.call(), contract.TargetSelection{TargetID: "pi"})
	fault := mustFault(t, err, "invalid_argument")
	if fault.Field != "target_id" {
		t.Fatalf("fault field = %q, want %q", fault.Field, "target_id")
	}
	if checks := f.checkedBindings(); len(checks) != 0 {
		t.Fatalf("authorization checks = %d, want none before the rejection", len(checks))
	}
	for _, event := range f.log.snapshot() {
		switch event {
		case "check", "credential", "acquire", "dns", "dial":
			t.Fatalf("unexpected %q work before the rejection: %v", event, f.log.snapshot())
		}
	}
	if _, statErr := os.Stat(f.pending); !os.IsNotExist(statErr) {
		t.Fatalf("pending trust file was touched before the rejection: %v", statErr)
	}
}

// TestConfiguredFirstContactReachesTrustGate is the W12 reproduction: a
// configured target whose resolved Ref is empty must reach the first-contact
// TOFU decision (trust_required with a pending id) instead of failing
// validation with invalid_argument/target_id.
func TestConfiguredFirstContactReachesTrustGate(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.target.Ref = ""
		f.seedTrust = false
	})
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	if !opaque(fault.Reference) {
		t.Fatalf("pending reference = %q, want a 32-hex issued id", fault.Reference)
	}
	checks := f.checkedBindings()
	if len(checks) != 1 || !opaque(string(checks[0].TargetRef)) {
		t.Fatalf("pre-trust binding target_ref = %+v, want one issued id", checks)
	}
}
