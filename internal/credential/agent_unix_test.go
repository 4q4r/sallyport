//go:build !windows

package credential

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestAcquireSSHAgentUsesExplicitNativeEndpoint(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sallyport-agent-")
	if err != nil {
		t.Fatalf("short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) }) // best-effort teardown: assertions do not depend on removing the temp tree
	socket := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }() // best-effort teardown: the test asserts the acquired material, not socket close
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	lease, err := newStore(t).Acquire(context.Background(), contract.CredentialSource{
		Kind:          "ssh_agent",
		AgentEndpoint: socket,
	})
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	defer func() { _ = lease.Close() }() // best-effort teardown: Lease.Close only zeroes memory
	material := lease.Material()
	if material.Kind != "ssh_agent" || material.AgentEndpoint != socket {
		t.Fatalf("agent material = %+v", material)
	}
	if len(material.Password) != 0 || len(material.PrivateKey) != 0 || len(material.Passphrase) != 0 {
		t.Fatalf("agent lease carried file material")
	}
}

func TestAcquireSSHAgentRejectsNonSocketAndRelativeEndpoint(t *testing.T) {
	store := newStore(t)
	regular := privateFixture(t, "not-a-socket", []byte("x"))
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_agent", AgentEndpoint: regular}); err == nil {
		t.Fatal("regular file accepted as an agent endpoint")
	}
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_agent", AgentEndpoint: "relative.sock"}); err == nil {
		t.Fatal("relative agent endpoint accepted")
	}
	missing := filepath.Join(t.TempDir(), "missing.sock")
	if _, err := store.Acquire(context.Background(), contract.CredentialSource{Kind: "ssh_agent", AgentEndpoint: missing}); err == nil {
		t.Fatal("missing agent endpoint accepted")
	}
}
