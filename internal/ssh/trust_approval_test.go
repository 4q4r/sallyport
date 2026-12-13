package ssh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	fixturePendingHost        = "fixture.example.test"
	fixturePendingFingerprint = "SHA256:fixture-fingerprint"
	fixturePendingKey         = "fixture-host-key-bytes"
)

// seedPendingRows writes one valid pending record per identifier.
func seedPendingRows(t *testing.T, pendingPath, knownHostsPath string, ids []string) {
	t.Helper()
	var content strings.Builder
	for _, id := range ids {
		entry := pendingEntry{
			ID:          id,
			Host:        fixturePendingHost,
			Port:        22,
			Algorithm:   "ssh-ed25519",
			Fingerprint: fixturePendingFingerprint,
			Key:         base64.StdEncoding.EncodeToString([]byte(fixturePendingKey)),
			KnownHosts:  knownHostsPath,
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			t.Fatalf("encode a pending record: %v", err)
		}
		content.Write(encoded)
		content.WriteByte('\n')
	}
	if err := os.WriteFile(pendingPath, []byte(content.String()), 0o600); err != nil {
		t.Fatalf("seeding pending records: %v", err)
	}
}

// pendingIDs returns count distinct opaque identifiers starting at base.
func pendingIDs(count, base int) []string {
	ids := make([]string, 0, count)
	for index := 0; index < count; index++ {
		ids = append(ids, fmt.Sprintf("%032x", base+index))
	}
	return ids
}

// TestPendingTrustListsConfiguredTargetsWithoutConnection proves a short-lived
// process that never connected can still list the configured pending keys.
func TestPendingTrustListsConfiguredTargetsWithoutConnection(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.trustTargets = []contract.Target{f.target} })
	seedPendingRows(t, f.pending, f.knownHosts, pendingIDs(1, 0))
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil {
		t.Fatalf("PendingTrust: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want exactly one", entries)
	}
	want := PendingTrust{
		ID:          "00000000000000000000000000000000",
		Host:        fixturePendingHost,
		Port:        22,
		Algorithm:   "ssh-ed25519",
		Fingerprint: fixturePendingFingerprint,
	}
	if entries[0] != want {
		t.Fatalf("entry = %+v, want %+v", entries[0], want)
	}
	if stats := f.server.stats(); stats.Connections != 0 || stats.AuthAttempts != 0 {
		t.Fatalf("trust listing opened %d connections and %d auth attempts", stats.Connections, stats.AuthAttempts)
	}
}

// TestApproveTrustPersistsConfiguredTargetWithoutConnection proves local
// approval appends the approved key and drops the pending row in a process that
// never connected.
func TestApproveTrustPersistsConfiguredTargetWithoutConnection(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.trustTargets = []contract.Target{f.target}
	})
	seedPendingRows(t, f.pending, f.knownHosts, pendingIDs(1, 0))
	if err := f.mgr.ApproveTrust(context.Background(), "00000000000000000000000000000000", fixturePendingFingerprint); err != nil {
		t.Fatalf("ApproveTrust: %v", err)
	}
	known, err := os.ReadFile(f.knownHosts)
	if err != nil {
		t.Fatalf("read known_hosts: %v", err)
	}
	want := fixturePendingHost + " ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte(fixturePendingKey)) + "\n"
	if string(known) != want {
		t.Fatalf("known_hosts = %q, want %q", known, want)
	}
	pending, err := readPending(f.pending)
	if err != nil {
		t.Fatalf("read pending: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending rows survived approval: %+v", pending)
	}
	if stats := f.server.stats(); stats.Connections != 0 || stats.AuthAttempts != 0 {
		t.Fatalf("approval opened %d connections and %d auth attempts", stats.Connections, stats.AuthAttempts)
	}
}

// TestApproveTrustUnknownConfiguredIDIsNotFound preserves the not_found code
// for an identifier no configured pending file holds.
func TestApproveTrustUnknownConfiguredIDIsNotFound(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.trustTargets = []contract.Target{f.target} })
	seedPendingRows(t, f.pending, f.knownHosts, pendingIDs(1, 0))
	expectFault(t, f.mgr.ApproveTrust(context.Background(), "ffffffffffffffffffffffffffffffff", fixturePendingFingerprint), "not_found")
}

// TestConfiguredPendingDirectoryIsInvalidArgument preserves the
// invalid_argument code for an unreadable configured pending path instead of
// reporting an empty trust state.
func TestConfiguredPendingDirectoryIsInvalidArgument(t *testing.T) {
	dir := t.TempDir()
	pendingDir := filepath.Join(dir, "pending_dir")
	if err := os.Mkdir(pendingDir, 0o700); err != nil {
		t.Fatalf("mkdir pending: %v", err)
	}
	f := newFixture(t, func(f *fixture) {
		target := f.target
		target.Trust = contract.TrustPolicy{
			KnownHostsFile:   filepath.Join(dir, "known_hosts"),
			PendingTrustFile: pendingDir,
		}
		f.trustTargets = []contract.Target{target}
	})
	if _, err := f.mgr.PendingTrust(context.Background()); err == nil {
		t.Fatal("PendingTrust accepted a directory as a pending file")
	} else {
		expectFault(t, err, "invalid_argument")
	}
	expectFault(t, f.mgr.ApproveTrust(context.Background(), "0123456789abcdef0123456789abcdef", "SHA256:x"), "invalid_argument")
}

// TestTrustStoresShareOneConfiguredPair proves duplicate declarations of one
// operator trust pair share a single store and therefore a single lock.
func TestTrustStoresShareOneConfiguredPair(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		second := f.target
		second.ID = "target-2"
		f.trustTargets = []contract.Target{f.target, second}
	})
	if got := len(f.mgr.trust); got != 1 {
		t.Fatalf("trust stores = %d, want one shared pair", got)
	}
}

// TestConfiguredPendingBoundIsEnforcedAcrossFiles proves the listing stays
// bounded when several configured files together exceed the entry budget.
func TestConfiguredPendingBoundIsEnforcedAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	otherPending := filepath.Join(dir, "pending_other")
	otherKnownHosts := filepath.Join(dir, "known_hosts_other")
	f := newFixture(t, func(f *fixture) {
		other := f.target
		other.ID = "target-2"
		other.Trust = contract.TrustPolicy{KnownHostsFile: otherKnownHosts, PendingTrustFile: otherPending}
		f.trustTargets = []contract.Target{f.target, other}
	})
	seedPendingRows(t, f.pending, f.knownHosts, pendingIDs(200, 0))
	seedPendingRows(t, otherPending, otherKnownHosts, pendingIDs(200, 1000))
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil {
		t.Fatalf("PendingTrust: %v", err)
	}
	if len(entries) != maxPendingEntries {
		t.Fatalf("entries = %d, want the %d entry bound", len(entries), maxPendingEntries)
	}
}

// TestUndeclaredPendingFileIsIgnored proves only configured pending files are
// read, so a stale file on disk cannot surface as trust state.
func TestUndeclaredPendingFileIsIgnored(t *testing.T) {
	dir := t.TempDir()
	seedPendingRows(t, filepath.Join(dir, "pending_undeclared"), filepath.Join(dir, "known_hosts_undeclared"), pendingIDs(1, 0))
	f := newFixture(t, func(f *fixture) {
		target := f.target
		target.Trust = contract.TrustPolicy{
			KnownHostsFile:   filepath.Join(dir, "known_hosts_declared"),
			PendingTrustFile: filepath.Join(dir, "pending_declared"),
		}
		f.trustTargets = []contract.Target{target}
	})
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil {
		t.Fatalf("PendingTrust: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("undeclared pending rows surfaced: %+v", entries)
	}
}

// TestConfiguredTargetWithoutPendingFileIsSkipped proves a trust pair without a
// pending destination is skipped instead of failing construction.
func TestConfiguredTargetWithoutPendingFileIsSkipped(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(f *fixture) {
		target := f.target
		target.Trust = contract.TrustPolicy{KnownHostsFile: filepath.Join(dir, "known_hosts")}
		f.trustTargets = []contract.Target{target}
	})
	if got := len(f.mgr.trust); got != 0 {
		t.Fatalf("trust stores = %d, want none without a pending file", got)
	}
	if _, err := f.mgr.PendingTrust(context.Background()); err != nil {
		t.Fatalf("PendingTrust: %v", err)
	}
}

// TestSeededTrustPairIsReusedByConnect pins the shared-key invariant between
// construction and connection: one configured pair stays one store after a
// connection resolves the same paths, so one mutex guards its pending file.
func TestSeededTrustPairIsReusedByConnect(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.trustTargets = []contract.Target{f.target} })
	if got := len(f.mgr.trust); got != 1 {
		t.Fatalf("trust stores at construction = %d, want one seeded pair", got)
	}
	var seeded *trustStore
	for _, store := range f.mgr.trust {
		seeded = store
	}
	f.connect()
	if got := len(f.mgr.trust); got != 1 {
		t.Fatalf("trust stores after one connection = %d, want the seeded pair only", got)
	}
	for _, store := range f.mgr.trust {
		if store != seeded {
			t.Fatal("the connection registered a second store for one configured pair")
		}
	}
}
