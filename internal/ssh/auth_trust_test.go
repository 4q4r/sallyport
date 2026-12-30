package ssh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func readFixtureKey(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(fixtureKeyPath(name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// TestCredentialMethodMatrix proves every explicit method is selected exactly
// as authorized, with no discovery or fallback across families.
func TestCredentialMethodMatrix(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		f := newFixture(t, nil)
		f.connect()
		stats := f.server.stats()
		if stats.PasswordAuths != 1 || stats.PublicKeyAuths != 0 {
			t.Fatalf("password auth stats = %+v", stats)
		}
	})
	t.Run("public-key", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.material = contract.SecretMaterial{Kind: "ssh_key", PrivateKey: readFixtureKey(t, "client_ed25519")}
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_key", KeyFile: "/fixture/key"}
		})
		f.connect()
		stats := f.server.stats()
		if stats.PublicKeyAuths != 1 || stats.PasswordAuths != 0 {
			t.Fatalf("public-key auth stats = %+v", stats)
		}
	})
	t.Run("passphrase-key", func(t *testing.T) {
		signer := loadFixtureSigner(t, "client_ed25519_passphrase", []byte(fixturePassphrase))
		f := newFixture(t, func(f *fixture) {
			f.server.setAuthorizedKey(signer.PublicKey())
			f.material = contract.SecretMaterial{
				Kind:       "ssh_key",
				PrivateKey: readFixtureKey(t, "client_ed25519_passphrase"),
				Passphrase: []byte(fixturePassphrase),
			}
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_key", KeyFile: "/fixture/passphrase_key"}
		})
		f.connect()
		stats := f.server.stats()
		if stats.PublicKeyAuths != 1 {
			t.Fatalf("passphrase key auth stats = %+v", stats)
		}
	})
}

// TestCredentialFailuresStayClosed proves a rejected or malformed credential
// never degrades into an alternate method or an unvetted connection.
func TestCredentialFailuresStayClosed(t *testing.T) {
	t.Run("wrong-password", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.material = contract.SecretMaterial{Kind: "ssh_password", Password: []byte("wrong")}
		})
		_, err := f.connectErr()
		expectFault(t, err, "connection_lost")
		if stats := f.server.stats(); stats.AuthAttempts == 0 {
			t.Fatal("server never saw the rejected password attempt")
		}
		if got := f.dialer.callCount(); got != 1 {
			t.Fatalf("dial attempts = %d, want exactly one", got)
		}
	})
	t.Run("unauthorized-key", func(t *testing.T) {
		alternate := loadFixtureSigner(t, "client_ed25519_alt", nil)
		f := newFixture(t, func(f *fixture) {
			f.server.setAuthorizedKey(alternate.PublicKey())
			f.material = contract.SecretMaterial{Kind: "ssh_key", PrivateKey: readFixtureKey(t, "client_ed25519")}
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_key", KeyFile: "/fixture/key"}
		})
		_, err := f.connectErr()
		expectFault(t, err, "connection_lost")
		stats := f.server.stats()
		if stats.PublicKeyAuths == 0 || stats.PasswordAuths != 0 {
			t.Fatalf("unauthorized key auth stats = %+v (password fallback must never happen)", stats)
		}
	})
	t.Run("material-family-mismatch", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.material = contract.SecretMaterial{Kind: "ssh_key", PrivateKey: readFixtureKey(t, "client_ed25519"), Password: []byte("extra")}
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_key", KeyFile: "/fixture/key"}
		})
		_, err := f.connectErr()
		expectFault(t, err, "credential_not_authorized")
		if calls := f.dialer.callCount(); calls != 0 {
			t.Fatalf("mismatched material dialed %d times", calls)
		}
		acquired, closed := f.creds.counts()
		if acquired != 1 || closed != 1 {
			t.Fatalf("lease accounting acquired=%d closed=%d, want 1/1", acquired, closed)
		}
	})
	t.Run("agent-without-endpoint", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.material = contract.SecretMaterial{Kind: "ssh_agent"}
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_agent", AgentEndpoint: ""}
		})
		_, err := f.connectErr()
		expectFault(t, err, "credential_not_authorized")
		if calls := f.dialer.callCount(); calls != 0 {
			t.Fatalf("agent fallback dialed %d times", calls)
		}
	})
	t.Run("source-with-mixed-fields", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.source = contract.CredentialSource{Ref: "cred-1", Kind: "ssh_password", PasswordFile: "/fixture/password", KeyFile: "/fixture/key"}
		})
		_, err := f.connectErr()
		expectFault(t, err, "credential_not_authorized")
		acquired, _ := f.creds.counts()
		if acquired != 0 || f.dialer.callCount() != 0 || f.resolver.calls() != 0 {
			t.Fatalf("mixed credential source reached downstream: acquired=%d dials=%d resolves=%d", acquired, f.dialer.callCount(), f.resolver.calls())
		}
	})
}

// TestProfileWithoutVettedAddressNeverReadsSecrets covers the wildcard profile
// intersection: a target whose profile contributes no permitted resolved IP
// cannot open a credential or dial anything.
func TestProfileWithoutVettedAddressNeverReadsSecrets(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.target.AllowedResolvedIPs = nil
	})
	_, err := f.connectErr()
	expectFault(t, err, "not_found")
	acquired, closed := f.creds.counts()
	if acquired != 0 || closed != 0 {
		t.Fatalf("credential leases acquired=%d closed=%d, want 0/0", acquired, closed)
	}
	if f.dialer.callCount() != 0 {
		t.Fatalf("dialed %d times without a vetted address", f.dialer.callCount())
	}
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("endpoint received %d auth attempts", stats.AuthAttempts)
	}
}

// TestWildcardProfileConnectsAnyResolvedAddress proves a wildcard profile
// accepts a resolver answer outside every exact list and dials it.
func TestWildcardProfileConnectsAnyResolvedAddress(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.target.AllowedResolvedIPs = nil
		f.target.AllowAnyResolvedIP = true
		f.resolver.addrs = []netip.Addr{netip.MustParseAddr("203.0.113.10")}
	})
	info, err := f.connectErr()
	if err != nil {
		t.Fatalf("Connect with wildcard resolved-IP policy: %v", err)
	}
	if info.ID == "" {
		t.Fatalf("Connect returned %#v", info)
	}
	if got := f.dialer.callCount(); got != 1 {
		t.Fatalf("dial count = %d, want 1", got)
	}
}

// TestVettedAddressTable pins the exact IPv4/IPv6 selection semantics.
func TestVettedAddressTable(t *testing.T) {
	one := mustAddr("192.0.2.10")
	other := mustAddr("198.51.100.7")
	cases := []struct {
		name     string
		resolved []netip.Addr
		allowed  []netip.Addr
		allowAny bool
		want     netip.Addr
		wantErr  bool
	}{
		{name: "single-permitted", resolved: []netip.Addr{one}, allowed: []netip.Addr{one}, want: one},
		{name: "first-of-two", resolved: []netip.Addr{one, mustAddr("192.0.2.11")}, allowed: []netip.Addr{one, mustAddr("192.0.2.11")}, want: one},
		{name: "mixed-fails-closed", resolved: []netip.Addr{one, other}, allowed: []netip.Addr{one}, wantErr: true},
		{name: "unpermitted", resolved: []netip.Addr{other}, allowed: []netip.Addr{one}, wantErr: true},
		{name: "exact-rejects-any-address", resolved: []netip.Addr{mustAddr("203.0.113.10")}, allowed: []netip.Addr{one}, wantErr: true},
		{name: "empty-resolved", resolved: nil, allowed: []netip.Addr{one}, wantErr: true},
		{name: "empty-allowed", resolved: []netip.Addr{one}, allowed: nil, wantErr: true},
		{name: "mapped-v4", resolved: []netip.Addr{mustAddr("::ffff:192.0.2.10")}, allowed: []netip.Addr{one}, want: one},
		{name: "unspecified-skipped", resolved: []netip.Addr{mustAddr("0.0.0.0"), one}, allowed: []netip.Addr{one}, want: one},
		{name: "zoned-unspecified", resolved: []netip.Addr{mustAddr("::%0")}, allowed: []netip.Addr{mustAddr("::")}, wantErr: true},
		{name: "zoned-unspecified-permitted-literal", resolved: []netip.Addr{mustAddr("::%0")}, allowed: []netip.Addr{mustAddr("::%0")}, wantErr: true},
		{name: "zoned-unspecified-skipped", resolved: []netip.Addr{mustAddr("::%0"), mustAddr("192.0.2.10")}, allowed: []netip.Addr{one}, want: one},
		{name: "zoned-candidate", resolved: []netip.Addr{mustAddr("2001:db8::1%eth0")}, allowed: []netip.Addr{mustAddr("2001:db8::1")}, want: mustAddr("2001:db8::1")},
		{name: "zoned-allowed", resolved: []netip.Addr{mustAddr("2001:db8::1")}, allowed: []netip.Addr{mustAddr("2001:db8::1%eth0")}, want: mustAddr("2001:db8::1")},
		{name: "zoned-mapped-v4", resolved: []netip.Addr{mustAddr("::ffff:192.0.2.10%eth0")}, allowed: []netip.Addr{one}, want: one},
		{name: "mapped-unspecified-alone", resolved: []netip.Addr{mustAddr("::ffff:0.0.0.0")}, allowed: []netip.Addr{mustAddr("::ffff:0.0.0.0")}, wantErr: true},
		{name: "mapped-unspecified", resolved: []netip.Addr{mustAddr("::ffff:0.0.0.0")}, allowed: []netip.Addr{mustAddr("0.0.0.0")}, wantErr: true},
		{name: "mapped-unspecified-zoned", resolved: []netip.Addr{mustAddr("::ffff:0.0.0.0%eth0")}, allowed: []netip.Addr{mustAddr("0.0.0.0")}, wantErr: true},
		{name: "mapped-unspecified-skipped", resolved: []netip.Addr{mustAddr("::ffff:0.0.0.0"), one}, allowed: []netip.Addr{mustAddr("0.0.0.0"), one}, want: one},
		{name: "wildcard-accepts-any-address", resolved: []netip.Addr{mustAddr("203.0.113.10")}, allowAny: true, want: mustAddr("203.0.113.10")},
		{name: "wildcard-first-of-two", resolved: []netip.Addr{one, other}, allowAny: true, want: one},
		{name: "wildcard-skips-invalid-unspecified", resolved: []netip.Addr{{}, mustAddr("0.0.0.0"), mustAddr("::"), mustAddr("::%0"), mustAddr("203.0.113.10")}, allowAny: true, want: mustAddr("203.0.113.10")},
		{name: "wildcard-all-unspecified", resolved: []netip.Addr{mustAddr("0.0.0.0"), mustAddr("::")}, allowAny: true, wantErr: true},
		{name: "wildcard-empty-resolved", resolved: nil, allowAny: true, wantErr: true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := vettedAddress(testCase.resolved, testCase.allowed, testCase.allowAny)
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("expected a fault, chose %s", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected fault: %v", err)
			}
			if got != testCase.want {
				t.Fatalf("chosen = %s, want %s", got, testCase.want)
			}
		})
	}
}

func mustAddr(value string) netip.Addr {
	addr, err := netip.ParseAddr(value)
	if err != nil {
		panic(err)
	}
	return addr
}

// TestTrustStoreIgnoresMalformedPendingLines proves corrupt local state is
// skipped rather than trusted, and that approval cannot be forged from junk.
func TestTrustStoreIgnoresMalformedPendingLines(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.seedTrust = false })
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	if err := os.WriteFile(f.pending, []byte("{not json}\n[]\n"+`{"id":"short"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write pending: %v", err)
	}
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil {
		t.Fatalf("PendingTrust: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("malformed pending rows surfaced: %+v", entries)
	}
	if err := f.mgr.ApproveTrust(context.Background(), fault.Reference, "SHA256:x"); err == nil {
		t.Fatal("approval of a non-existent pending row succeeded")
	}
}

// TestTrustOversizedKnownHostsFailsClosed proves bounded file reads reject
// oversized operator trust state before any credential use.
func TestTrustOversizedKnownHostsFailsClosed(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.seedTrust = false })
	oversized := make([]byte, maxTrustFileBytes+1)
	for index := range oversized {
		oversized[index] = '#'
	}
	if err := os.WriteFile(f.knownHosts, oversized, 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	_, err := f.connectErr()
	expectFault(t, err, "invalid_argument")
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("oversized trust file allowed %d auth attempts", stats.AuthAttempts)
	}
}

// TestTrustPendingBoundRefusesNewRows proves the pending file is bounded and a
// full file fails closed instead of growing without limit.
func TestTrustPendingBoundRefusesNewRows(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.seedTrust = false })
	var content strings.Builder
	for index := 0; index < maxPendingEntries; index++ {
		entry := pendingEntry{
			ID:          fmt.Sprintf("%032x", index),
			Host:        "fixture.example.test",
			Port:        22,
			Algorithm:   "ssh-ed25519",
			Fingerprint: fmt.Sprintf("SHA256:seed%d", index),
			Key:         base64.StdEncoding.EncodeToString([]byte{byte(index)}),
			KnownHosts:  f.knownHosts,
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			t.Fatalf("marshal seed entry: %v", err)
		}
		content.Write(encoded)
		content.WriteByte('\n')
	}
	if err := os.WriteFile(f.pending, []byte(content.String()), 0o600); err != nil {
		t.Fatalf("write full pending file: %v", err)
	}
	_, err := f.connectErr()
	expectFault(t, err, "request_too_large")
	// The lease is opened locally to build the auth methods, but an unapproved
	// host key aborts the handshake before any credential byte is offered to
	// the endpoint; the failed lease must be closed, not leaked.
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("full pending file allowed %d auth attempts", stats.AuthAttempts)
	}
	if acquired, closed := f.creds.counts(); acquired != closed {
		t.Fatalf("credential leases acquired=%d closed=%d after trust rejection", acquired, closed)
	}
}
