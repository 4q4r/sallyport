package credential

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

const sentinelSecret = "SENTINEL_CREDENTIAL_5d2a"

func privateFixture(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newStore(t *testing.T) *Store {
	t.Helper()
	store, err := NewStore(Options{})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

func TestNewStoreBounds(t *testing.T) {
	if _, err := NewStore(Options{MaxSourceBytes: -1}); err == nil {
		t.Fatal("negative source ceiling accepted")
	}
	if _, err := NewStore(Options{MaxSourceBytes: MaxSourceBytes + 1}); err == nil {
		t.Fatal("ceiling above the initial 1 MiB bound accepted")
	}
	store, err := NewStore(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if store.maxSourceBytes != MaxSourceBytes {
		t.Fatalf("default ceiling = %d, want %d", store.maxSourceBytes, MaxSourceBytes)
	}
}

func TestAcquireSSHPassword(t *testing.T) {
	path := privateFixture(t, "password", []byte("s3cret-value"))
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{
		Kind:         "ssh_password",
		PasswordFile: path,
	})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer func() { _ = lease.Close() }() // best-effort teardown: Lease.Close only zeroes memory
	material := lease.Material()
	if material.Kind != "ssh_password" {
		t.Fatalf("kind = %q", material.Kind)
	}
	if string(material.Password) != "s3cret-value" {
		t.Fatalf("password mismatch")
	}
	if len(material.PrivateKey) != 0 || len(material.Passphrase) != 0 || material.AgentEndpoint != "" {
		t.Fatalf("unexpected extra material: %+v", material)
	}
}

func TestAcquireSSHKeyAndPassphrase(t *testing.T) {
	key := privateFixture(t, "id_key", []byte("PRIVATE-KEY-BYTES"))
	pass := privateFixture(t, "passphrase", []byte("key-passphrase"))
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{
		Kind:           "ssh_key",
		KeyFile:        key,
		PassphraseFile: pass,
	})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer func() { _ = lease.Close() }() // best-effort teardown: Lease.Close only zeroes memory
	material := lease.Material()
	if material.Kind != "ssh_key" || string(material.PrivateKey) != "PRIVATE-KEY-BYTES" {
		t.Fatalf("key material mismatch: %+v", material)
	}
	if string(material.Passphrase) != "key-passphrase" {
		t.Fatalf("passphrase mismatch")
	}
}

func TestAcquireRDPPassword(t *testing.T) {
	path := privateFixture(t, "rdp", []byte("rdp-password"))
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{
		Kind:         "rdp_password",
		PasswordFile: path,
	})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer func() { _ = lease.Close() }() // best-effort teardown: Lease.Close only zeroes memory
	if got := string(lease.Material().Password); got != "rdp-password" {
		t.Fatalf("password = %q", got)
	}
}

func TestAcquireRejectsInvalidKindAndConflictingSources(t *testing.T) {
	password := privateFixture(t, "password", []byte("pw"))
	key := privateFixture(t, "key", []byte("key"))
	cases := []contract.CredentialSource{
		{Kind: ""},
		{Kind: "unknown", PasswordFile: password},
		{Kind: "ssh_password"},
		{Kind: "ssh_password", PasswordFile: password, KeyFile: key},
		{Kind: "ssh_password", PasswordFile: password, AgentEndpoint: "x"},
		{Kind: "ssh_key"},
		{Kind: "ssh_key", KeyFile: key, PasswordFile: password},
		{Kind: "ssh_key", KeyFile: key, AgentEndpoint: "x"},
		{Kind: "ssh_agent"},
		{Kind: "ssh_agent", AgentEndpoint: "x", PasswordFile: password},
		{Kind: "rdp_password", KeyFile: key},
		{Kind: "rdp_password", PasswordFile: password, PassphraseFile: password},
	}
	store := newStore(t)
	for i, source := range cases {
		if _, err := store.Acquire(context.Background(), source); err == nil {
			t.Fatalf("case %d (%+v) was accepted", i, source)
		}
	}
}

func TestAcquireHasNoSourceFallback(t *testing.T) {
	key := privateFixture(t, "key", []byte("key"))
	socket := filepath.Join(t.TempDir(), "unused.sock")
	t.Setenv("SSH_AUTH_SOCK", socket)
	store := newStore(t)
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{
		Kind:         "ssh_password",
		PasswordFile: filepath.Join(t.TempDir(), "missing-password"),
		KeyFile:      key,
	}); err == nil {
		t.Fatal("missing password fell back to the key file")
	}
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_agent"}); err == nil {
		t.Fatal("empty agent endpoint discovered SSH_AUTH_SOCK")
	}
}

func TestAcquireRejectsOversizeSource(t *testing.T) {
	store, err := NewStore(Options{MaxSourceBytes: 4})
	if err != nil {
		t.Fatal(err)
	}
	exact := privateFixture(t, "exact", []byte("1234"))
	if lease, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: exact}); err != nil {
		t.Fatalf("exact bound rejected: %v", err)
	} else {
		_ = lease.Close() // best-effort teardown: Lease.Close only zeroes memory
	}
	over := privateFixture(t, "over", []byte("12345"))
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: over}); err == nil {
		t.Fatal("oversize source accepted")
	}
	huge := make([]byte, MaxSourceBytes+1)
	if _, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{
		Kind:         "rdp_password",
		PasswordFile: privateFixture(t, "huge", huge),
	}); err == nil {
		t.Fatal("source above the default 1 MiB ceiling accepted")
	}
}

func TestAcquireRejectsSymlinkAndNonRegularSource(t *testing.T) {
	path := privateFixture(t, "real", []byte("pw"))
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	store := newStore(t)
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: link}); err == nil {
		t.Fatal("symlink source accepted")
	}
	dir := filepath.Join(t.TempDir(), "adir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: dir}); err == nil {
		t.Fatal("directory source accepted")
	}
}

func TestAcquireRejectsPermissiveSource(t *testing.T) {
	path := privateFixture(t, "shared", []byte("pw"))
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: path}); err == nil {
		t.Fatal("group-readable source accepted")
	}
}

func TestAcquireContextCancellation(t *testing.T) {
	path := privateFixture(t, "password", []byte("pw"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newStore(t).Acquire(ctx, contract.CredentialSource{Kind: "ssh_password", PasswordFile: path}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Acquire error = %v, want context.Canceled", err)
	}
}

func TestAcquireErrorsDoNotExposePathsOrContents(t *testing.T) {
	store := newStore(t)
	missing := filepath.Join(t.TempDir(), sentinelSecret)
	_, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: missing})
	if err == nil {
		t.Fatal("expected missing-source error")
	}
	if strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("error exposed source path: %v", err)
	}
	over := privateFixture(t, sentinelSecret+".txt", []byte(sentinelSecret+"-payload"))
	store, _ = NewStore(Options{MaxSourceBytes: 4})
	_, err = store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: over})
	if err == nil {
		t.Fatal("expected oversize error")
	}
	if strings.Contains(err.Error(), sentinelSecret) {
		t.Fatalf("error exposed path or content: %v", err)
	}
}

func TestLeaseCloseClearsAndIsIdempotent(t *testing.T) {
	path := privateFixture(t, "password", []byte("secret-bytes"))
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: path})
	if err != nil {
		t.Fatal(err)
	}
	material := lease.Material()
	if err := lease.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if !allZero(material.Password) || len(lease.Material().Password) != 0 || lease.Material().Kind != "" {
		t.Fatalf("lease material was not cleared")
	}
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func TestLeaseMaterialFormattingAndSerializationAreRedacted(t *testing.T) {
	path := privateFixture(t, "password", []byte("s3cret-value"))
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Close() }() // best-effort teardown: Lease.Close only zeroes memory
	material := lease.Material()
	formatted := fmt.Sprintf("%v %+v", material, material)
	if strings.Contains(formatted, "s3cret-value") {
		t.Fatalf("formatted material exposed the secret: %q", formatted)
	}
	if _, err := json.Marshal(material); err == nil {
		t.Fatal("SecretMaterial serialized without an explicit error")
	}
}

func TestStoreRejectsAcquireAfterClose(t *testing.T) {
	store := newStore(t)
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_password", PasswordFile: "x"}); err == nil {
		t.Fatal("closed store accepted a source")
	}
}

func TestCloseReadSourceSurfacesCloseFailureOnlyWithoutEarlierError(t *testing.T) {
	closeErr := errors.New("close denied")

	payload := []byte(sentinelSecret)
	data, err := closeReadSource(func() error { return closeErr }, payload, nil)
	if data != nil {
		t.Fatalf("data = %q, want nil after a close failure", data)
	}
	if !errors.Is(err, closeErr) {
		t.Fatalf("error = %v, want the close failure", err)
	}
	if !strings.Contains(err.Error(), "read_source") {
		t.Fatalf("error = %v, want the read_source operation", err)
	}
	if !allZero(payload) {
		t.Fatalf("payload was not zeroed on close failure: %q", payload)
	}

	earlier := errors.New("read failed")
	data, err = closeReadSource(func() error { return closeErr }, []byte(sentinelSecret), earlier)
	if data != nil {
		t.Fatalf("data = %q, want nil after a close failure with an earlier error", data)
	}
	if !errors.Is(err, earlier) {
		t.Fatalf("error = %v, want the earlier error", err)
	}
	if errors.Is(err, closeErr) {
		t.Fatalf("error %v masked the earlier error with the close failure", err)
	}

	data, err = closeReadSource(func() error { return nil }, []byte("ok"), nil)
	if err != nil || string(data) != "ok" {
		t.Fatalf("healthy close returned %q, %v; want ok, nil", data, err)
	}
}
