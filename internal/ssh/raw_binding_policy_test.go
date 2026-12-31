package ssh

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/access"
	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/output"
	"github.com/4q4r/sallyport/internal/privatefs"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// storeOutputs adapts the production output spool to the manager's Outputs
// port exactly as the application composition root does.
type storeOutputs struct{ store *output.Store }

func (o storeOutputs) Prepare(ctx context.Context, binding contract.Binding, specs []contract.BlockSpec) (OutputWriter, error) {
	writer, err := o.store.Prepare(ctx, binding, specs)
	if err != nil {
		return nil, err
	}
	return writer, nil
}

// newTestOutputStore wires the production output store with one private output
// root, the real authorizer and the fixture seams.
func newTestOutputStore(t *testing.T, generation contract.Generation, limits contract.OutputLimits, authorizer output.Authorizer, clock contract.Clock, ids contract.NewID) *output.Store {
	t.Helper()
	root, err := privatefs.OpenRoot(privatefs.Options{Directory: filepath.Join(t.TempDir(), "output"), Generation: generation, Purpose: "output"})
	if err != nil {
		t.Fatalf("opening the private output root: %v", err)
	}
	store, err := output.NewStore(output.Options{Limits: limits, Generation: generation}, output.Dependencies{
		OpenFile:   root.Open,
		RemoveFile: root.Remove,
		Authorizer: authorizer,
		Clock:      clock,
		NewID:      ids,
	})
	if err != nil {
		_ = root.Cleanup(context.Background())
		t.Fatalf("building the output store: %v", err)
	}
	t.Cleanup(func() {
		if err := store.Close(context.Background()); err != nil {
			t.Errorf("closing the output store: %v", err)
		}
		if err := root.Cleanup(context.Background()); err != nil {
			t.Errorf("cleaning the private output root: %v", err)
		}
	})
	return store
}

// rawBindingPolicyConfig writes one raw-only configuration with the [ssh]
// trust pair and one credential, seeded with the fixture host key.
func rawBindingPolicyConfig(t *testing.T, hostKeyLine string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(hostKeyLine+"\n"), 0o600); err != nil {
		t.Fatalf("seeding the policy known_hosts: %v", err)
	}
	body := `[ssh]
allow_raw_targets = true
allowed_hosts = ["fixture.example.test"]
allowed_resolved_ips = ["192.0.2.10"]
known_hosts_file = "known_hosts"
pending_trust_file = "pending_trust"

[ssh.reconnect]
retries = 0
initial_delay_ms = 1
max_delay_ms = 2

[credentials.cred-1]
kind = "ssh_password"
password_file = "password"
`
	path := filepath.Join(dir, "sallyport.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("writing the raw policy configuration: %v", err)
	}
	return path
}

// TestRawEndpointFollowOnToolsThroughRealPolicy proves the config -> access
// policy -> SSH manager chain for one raw endpoint: a raw ssh_connect reaches
// the host, then command staging, output reads and an explicit reconnect pass
// the real access policy with their own follow-on tool names.
func TestRawEndpointFollowOnToolsThroughRealPolicy(t *testing.T) {
	hostKey := loadFixtureSigner(t, "host_ed25519", nil)
	hostPublic := hostKey.PublicKey()
	hostLine := hostKeyPattern("fixture.example.test", 22) + " " + hostPublic.Type() + " " +
		base64.StdEncoding.EncodeToString(hostPublic.Marshal())
	snapshot, err := config.Load(rawBindingPolicyConfig(t, hostLine))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	policy, err := access.NewPolicy(snapshot.Policy())
	if err != nil {
		t.Fatalf("access.NewPolicy: %v", err)
	}
	limits := snapshot.Limits()

	var outStore *output.Store
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.owner = contract.Owner{Principal: contract.PrincipalID("local"), ServerGeneration: f.owner.ServerGeneration}
		f.limits = limits
		f.authorizer = policy
		f.inputPort = storeInputs{store: newCommandUploadStore(t, f.owner.ServerGeneration, policy, &advancingClock{now: time.Now()}, f.ids.New)}
		outStore = newTestOutputStore(t, f.owner.ServerGeneration, limits.Output, policy, realClock{}, f.ids.New)
		f.outputPort = storeOutputs{store: outStore}
	})

	ctx := context.Background()
	connection, err := f.mgr.Connect(ctx, f.call(), contract.TargetSelection{Raw: &contract.RawSSH{
		Host: "fixture.example.test", Port: 22, Username: fixtureUser, CredentialRef: "cred-1",
	}})
	if err != nil {
		t.Fatalf("raw Connect through real policy: %v", err)
	}
	f.conn = connection
	if stats := f.server.stats(); stats.AuthAttempts != 1 {
		t.Fatalf("authentication attempts = %d, want 1", stats.AuthAttempts)
	}

	// Follow-on job: the production input store calls Check(..., "ssh_execute").
	first := f.execute("tag raw", toolargs.ExecuteOptions{})
	if done := f.waitTerminal(first.ID); done.State != "completed" {
		t.Fatalf("raw job state = %q fault=%+v", done.State, done.Fault)
	}

	// Follow-on output: the production output store calls
	// Check(..., "ssh_output_read") on status and page reads.
	info := f.job(first.ID)
	if info.Output.Ref == "" {
		t.Fatal("completed raw job has no output reference")
	}
	status, err := outStore.Status(ctx, f.owner, info.Output.Ref)
	if err != nil {
		t.Fatalf("output status through real policy: %v", err)
	}
	if len(status.Streams) != 2 {
		t.Fatalf("output streams = %d, want 2", len(status.Streams))
	}
	page, err := outStore.Read(ctx, f.call(), contract.PageRequest{Ref: info.Output.Ref, Cursor: status.Streams[0].InitialCursor})
	if err != nil {
		t.Fatalf("output read through real policy: %v", err)
	}
	if string(page.Data) != "raw\n" {
		t.Fatalf("raw job stdout page = %q, want %q", page.Data, "raw\n")
	}

	// Follow-on reconnect: lose the transport while one job runs and one job is
	// retained, so explicit Reconnect re-authorizes with "ssh_reconnect".
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	follower := f.execute("tag follower", toolargs.ExecuteOptions{})
	f.waitJob(follower.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	if interrupted := f.waitTerminal(running.ID); interrupted.State != "interrupted" {
		t.Fatalf("lost raw job state = %q", interrupted.State)
	}
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})
	reconnected, err := f.mgr.Reconnect(ctx, f.call(), connection.ID)
	if err != nil {
		t.Fatalf("raw Reconnect through real policy: %v", err)
	}
	if reconnected.ID != connection.ID {
		t.Fatalf("reconnected ID = %q, want %q", reconnected.ID, connection.ID)
	}
}
