package ssh

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	xssh "golang.org/x/crypto/ssh"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// managerSurface freezes the exact IF-1 facade: 18 methods, no exported drift.
type managerSurface interface {
	Connect(context.Context, contract.Call, contract.TargetSelection) (contract.ConnectionInfo, error)
	Reconnect(context.Context, contract.Call, contract.ConnectionID) (contract.ConnectionInfo, error)
	CloseConnection(context.Context, contract.Call, contract.ConnectionID) (contract.ConnectionInfo, error)
	Connections(context.Context, contract.Owner, contract.ListQuery) (contract.ConnectionPage, error)
	Execute(context.Context, contract.Call, toolargs.SSHExecute) (contract.JobInfo, error)
	JobStatus(context.Context, contract.Owner, contract.JobID) (contract.JobInfo, error)
	Jobs(context.Context, contract.Owner, contract.ConnectionID, contract.ListQuery) (contract.JobPage, error)
	CancelJob(context.Context, contract.Call, contract.JobID) (contract.CancelReceipt, error)
	Resume(context.Context, contract.Call, contract.ConnectionID, []contract.JobID) (contract.ResumeReceipt, error)
	BeginCommandUpload(context.Context, contract.Call, contract.ConnectionID, int64, [32]byte) (contract.UploadInfo, error)
	CommandUploadChunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error)
	CommitCommandUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	AbortCommandUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	CommandUploadStatus(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error)
	Revoke(context.Context, contract.PrincipalID) error
	Close(context.Context) error
	PendingTrust(context.Context) ([]PendingTrust, error)
	ApproveTrust(context.Context, string, string) error
}

var _ managerSurface = (*Manager)(nil)

func (f *fixture) assertNoDownstream(t *testing.T) {
	t.Helper()
	acquired, _ := f.creds.counts()
	if acquired != 0 {
		t.Fatalf("credential acquired %d times, want 0", acquired)
	}
	if calls := f.dialer.callCount(); calls != 0 {
		t.Fatalf("dialed %d times, want 0", calls)
	}
	if calls := f.resolver.calls(); calls != 0 {
		t.Fatalf("resolved %d times, want 0", calls)
	}
	for _, event := range []string{"acquire", "dns", "dial"} {
		if index := f.log.index(event); index >= 0 {
			t.Fatalf("unexpected %q event in %v", event, f.log.snapshot())
		}
	}
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("server saw %d authentication attempts, want 0", stats.AuthAttempts)
	}
}

func TestConnectAuthorizationPrecedesSecretDNSAndDial(t *testing.T) {
	f := newFixture(t, nil)
	info := f.connect()
	if info.ID == "" || info.Binding.ConnectionID != info.ID {
		t.Fatalf("connection projection = %+v", info)
	}
	events := f.log.snapshot()
	order := []string{"resolve", "check", "credential", "dns", "acquire", "dial"}
	previous := -1
	for _, event := range order {
		index := f.log.index(event)
		if index < 0 {
			t.Fatalf("event %q missing from %v", event, events)
		}
		if index <= previous {
			t.Fatalf("event %q out of order in %v", event, events)
		}
		previous = index
	}
	if stats := f.server.stats(); stats.AuthAttempts != 1 {
		t.Fatalf("authentication attempts = %d, want 1", stats.AuthAttempts)
	}
	addresses := f.dialer.addresses()
	if len(addresses) != 1 || addresses[0] != "192.0.2.10:22" {
		t.Fatalf("dialed addresses = %v, want only the vetted IP", addresses)
	}
}

func TestConnectDenialsNeverReadSecretsOrDial(t *testing.T) {
	cases := []struct {
		name       string
		resolveErr error
		checkErr   error
		credErr    error
		want       contract.ErrorCode
	}{
		{name: "wildcard-profile-denied", resolveErr: fault("unknown_target"), want: "unknown_target"},
		{name: "wildcard-resolved-ip-denied", checkErr: fault("not_found"), want: "not_found"},
		{name: "wildcard-principal-denied", checkErr: fault("not_found"), want: "not_found"},
		{name: "credential-denied", credErr: fault("credential_not_authorized"), want: "credential_not_authorized"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newFixture(t, nil)
			f.auth.setErrors(testCase.resolveErr, testCase.checkErr, testCase.credErr)
			_, err := f.connectErr()
			expectFault(t, err, testCase.want)
			f.assertNoDownstream(t)
		})
	}
}

func TestConnectRejectsMixedAndUnpermittedResolvedAnswers(t *testing.T) {
	allowed := netip.MustParseAddr("192.0.2.10")
	forbidden := netip.MustParseAddr("198.51.100.7")
	cases := []struct {
		name    string
		answers []netip.Addr
	}{
		{name: "mixed", answers: []netip.Addr{allowed, forbidden}},
		{name: "unpermitted", answers: []netip.Addr{forbidden}},
		{name: "empty", answers: nil},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newFixture(t, nil)
			f.resolver.set(testCase.answers, nil)
			_, err := f.connectErr()
			expectFault(t, err, "not_found")
			if calls := f.dialer.callCount(); calls != 0 {
				t.Fatalf("dialed %d times after a forbidden DNS answer", calls)
			}
			if stats := f.server.stats(); stats.AuthAttempts != 0 {
				t.Fatalf("credentials reached the endpoint: %d auth attempts", stats.AuthAttempts)
			}
			acquired, closed := f.creds.counts()
			if acquired != 0 || closed != 0 {
				t.Fatalf("forbidden DNS answer opened %d credential lease(s), want 0", acquired)
			}
			if calls := f.resolver.calls(); calls != 1 {
				t.Fatalf("resolves = %d, want exactly one", calls)
			}
			if index := f.log.index("acquire"); index >= 0 {
				t.Fatalf("credential acquired before the vetted answer: %v", f.log.snapshot())
			}
		})
	}
}

func TestConnectRawSelectionAndValidation(t *testing.T) {
	f := newFixture(t, nil)
	selection := contract.TargetSelection{Raw: &contract.RawSSH{Host: "raw.example.test", Port: 2222, Username: fixtureUser, CredentialRef: "cred-1"}}
	if _, err := f.mgr.Connect(context.Background(), f.call(), selection); err != nil {
		t.Fatalf("raw Connect: %v", err)
	}
	bad := []contract.TargetSelection{
		{},
		{Raw: &contract.RawSSH{Host: "", Username: fixtureUser, CredentialRef: "cred-1"}},
		{Raw: &contract.RawSSH{Host: "raw.example.test", Username: "", CredentialRef: "cred-1"}},
		{Raw: &contract.RawSSH{Host: "raw.example.test", Username: fixtureUser, CredentialRef: ""}},
	}
	for index, selection := range bad {
		if _, err := f.mgr.Connect(context.Background(), f.call(), selection); err == nil {
			t.Fatalf("selection %d unexpectedly accepted", index)
		}
	}
}

func TestRawTargetTrustVerification(t *testing.T) {
	rawSelection := contract.TargetSelection{Raw: &contract.RawSSH{Host: "fixture.example.test", Port: 22, Username: fixtureUser, CredentialRef: "cred-1"}}

	t.Run("configured known hosts passes validation and trust verification", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.target.ID = ""
			f.target.Ref = ""
		})
		if _, err := f.mgr.Connect(context.Background(), f.call(), rawSelection); err != nil {
			t.Fatalf("raw Connect: %v", err)
		}
		if stats := f.server.stats(); stats.AuthAttempts != 1 {
			t.Fatalf("authentication attempts = %d, want 1", stats.AuthAttempts)
		}
	})

	t.Run("unknown raw host parks pending entry", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.target.ID = ""
			f.target.Ref = ""
			f.seedTrust = false
		})
		_, err := f.mgr.Connect(context.Background(), f.call(), rawSelection)
		fault := mustFault(t, err, "trust_required")
		if !opaque(fault.Reference) {
			t.Fatalf("trust reference = %q, want a pending id", fault.Reference)
		}
		entries, pendingErr := f.mgr.PendingTrust(context.Background())
		if pendingErr != nil || len(entries) != 1 || entries[0].ID != fault.Reference {
			t.Fatalf("PendingTrust = %v, %v", entries, pendingErr)
		}
		if stats := f.server.stats(); stats.AuthAttempts != 0 {
			t.Fatalf("first-seen raw endpoint received %d auth attempts, want 0", stats.AuthAttempts)
		}
	})

	t.Run("empty known hosts fails closed", func(t *testing.T) {
		f := newFixture(t, func(f *fixture) {
			f.target.ID = ""
			f.target.Ref = ""
			f.target.Trust.KnownHostsFile = ""
		})
		_, err := f.mgr.Connect(context.Background(), f.call(), rawSelection)
		expectFault(t, err, "trust_required")
		f.assertNoDownstream(t)
	})
}

func TestConnectRequiresEffectGate(t *testing.T) {
	f := newFixture(t, nil)
	_, err := f.mgr.Connect(context.Background(), contract.Call{Owner: f.owner}, contract.TargetSelection{TargetID: f.target.ID})
	expectFault(t, err, "response_budget")
	f.assertNoDownstream(t)
}

func TestTrustFirstSeenIsPendingAndNeverAuthenticates(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.seedTrust = false })
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	if !opaque(fault.Reference) {
		t.Fatalf("trust reference = %q, want a pending id", fault.Reference)
	}
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("first-seen endpoint received %d auth attempts, want 0", stats.AuthAttempts)
	}
	entries, err := f.mgr.PendingTrust(context.Background())
	if err != nil || len(entries) != 1 {
		t.Fatalf("PendingTrust = %v, %v", entries, err)
	}
	entry := entries[0]
	if entry.ID != fault.Reference || entry.Host != f.target.Host || entry.Port != f.target.Port || entry.Algorithm != "ssh-ed25519" || !strings.HasPrefix(entry.Fingerprint, "SHA256:") {
		t.Fatalf("pending entry = %+v", entry)
	}
	// A second failed handshake must not duplicate the pending row.
	if _, err := f.connectErr(); err == nil {
		t.Fatal("second connect to an unapproved key unexpectedly succeeded")
	}
	entries, err = f.mgr.PendingTrust(context.Background())
	if err != nil || len(entries) != 1 {
		t.Fatalf("pending rows after repeat = %v, %v", entries, err)
	}
	if err := f.mgr.ApproveTrust(context.Background(), entry.ID, "SHA256:not-the-key"); err == nil {
		t.Fatal("wrong fingerprint approval unexpectedly succeeded")
	}
	approved := f.approveFirstPending()
	if approved.ID != entry.ID {
		t.Fatalf("approved %s, want %s", approved.ID, entry.ID)
	}
	known, err := os.ReadFile(f.knownHosts)
	if err != nil || !strings.Contains(string(known), entry.Algorithm+" ") {
		t.Fatalf("known_hosts = %q, err=%v", known, err)
	}
	entries, err = f.mgr.PendingTrust(context.Background())
	if err != nil || len(entries) != 0 {
		t.Fatalf("pending rows after approval = %v, %v", entries, err)
	}
	f.connect()
	if stats := f.server.stats(); stats.AuthAttempts != 1 {
		t.Fatalf("approved connection auth attempts = %d, want 1", stats.AuthAttempts)
	}
}

func TestTrustChangedKeyFailsClosed(t *testing.T) {
	original := loadFixtureSigner(t, "host_ed25519", nil)
	alternate := loadFixtureSigner(t, "host_ed25519_alt", nil)
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.server.setHostKey(alternate)
		f.writeKnownHosts(f.knownHostLine(original.PublicKey()))
	})
	_, err := f.connectErr()
	expectFault(t, err, "host_key_changed")
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("changed-key endpoint received %d auth attempts", stats.AuthAttempts)
	}
	entries, pendingErr := f.mgr.PendingTrust(context.Background())
	if pendingErr != nil || len(entries) != 0 {
		t.Fatalf("changed key wrote pending rows: %v, %v", entries, pendingErr)
	}
}

func TestTrustRevokedKeyFailsClosed(t *testing.T) {
	host := loadFixtureSigner(t, "host_ed25519", nil)
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.writeKnownHosts("@revoked " + f.knownHostLine(host.PublicKey()))
	})
	_, err := f.connectErr()
	expectFault(t, err, "host_key_changed")
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("revoked endpoint received %d auth attempts", stats.AuthAttempts)
	}
}

func TestTrustDifferentAlgorithmFallsBackToPending(t *testing.T) {
	host := loadFixtureSigner(t, "host_ed25519", nil)
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.writeKnownHosts(hostKeyPattern(f.target.Host, f.target.Port) + " ssh-rsa " + base64.StdEncoding.EncodeToString(host.PublicKey().Marshal()))
	})
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	if !opaque(fault.Reference) {
		t.Fatalf("reference = %q", fault.Reference)
	}
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("different-algorithm endpoint received %d auth attempts", stats.AuthAttempts)
	}
}

func TestTrustHashedKnownHosts(t *testing.T) {
	host := loadFixtureSigner(t, "host_ed25519", nil)
	salt := []byte("fixture-salt")
	f := newFixture(t, func(f *fixture) {
		mac := hmac.New(sha1.New, salt)
		mac.Write([]byte(f.target.Host))
		hashed := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		f.seedTrust = false
		f.writeKnownHosts(hashed + " ssh-ed25519 " + base64.StdEncoding.EncodeToString(host.PublicKey().Marshal()))
	})
	f.connect()
}

func TestTrustCannotBeApprovedBehindAKnownDifferentKey(t *testing.T) {
	f := newFixture(t, func(f *fixture) { f.seedTrust = false })
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	entries, pendingErr := f.mgr.PendingTrust(context.Background())
	if pendingErr != nil || len(entries) != 1 {
		t.Fatalf("pending rows = %v, %v", entries, pendingErr)
	}
	other := loadFixtureSigner(t, "host_ed25519_alt", nil)
	line := f.knownHostLine(other.PublicKey())
	if err := os.WriteFile(f.knownHosts, []byte(line+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	err = f.mgr.ApproveTrust(context.Background(), fault.Reference, entries[0].Fingerprint)
	expectFault(t, err, "host_key_changed")
}

func TestTrustMissingPendingFileStillFailsClosed(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.seedTrust = false
		f.target.Trust.PendingTrustFile = ""
	})
	_, err := f.connectErr()
	fault := mustFault(t, err, "trust_required")
	if fault.Reference != "" {
		t.Fatalf("reference = %q, want empty without a pending file", fault.Reference)
	}
	if stats := f.server.stats(); stats.AuthAttempts != 0 {
		t.Fatalf("endpoint received %d auth attempts", stats.AuthAttempts)
	}
}

func TestKnownHostsMatchingSemantics(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"example.test", "example.test", true},
		{"*.example.test", "api.example.test", true},
		{"*.example.test", "example.test", false},
		{"example.test,other.test", "other.test", true},
		{"*.example.test,!bad.example.test", "bad.example.test", false},
		{"*.example.test,!bad.example.test", "ok.example.test", true},
		{"api?.example.test", "api1.example.test", true},
		{"API.EXAMPLE.TEST", "api.example.test", true},
		{"[example.test]:2222", "[example.test]:2222", true},
	}
	for _, testCase := range cases {
		if got := knownHostMatches(testCase.pattern, testCase.host); got != testCase.want {
			t.Fatalf("knownHostMatches(%q, %q) = %v, want %v", testCase.pattern, testCase.host, got, testCase.want)
		}
	}
}

func TestConnectionsAndJobsPaging(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	ids := make([]contract.JobID, 0, 3)
	for index := range 3 {
		job := f.execute("tag job"+string(rune('a'+index)), toolargs.ExecuteOptions{})
		ids = append(ids, job.ID)
	}
	for _, id := range ids {
		f.waitTerminal(id)
	}
	page, err := f.mgr.Jobs(context.Background(), f.owner, connection.ID, contract.ListQuery{Limit: 2})
	if err != nil {
		t.Fatalf("Jobs page 1: %v", err)
	}
	if len(page.Items) != 2 || page.NextCursor == "" {
		t.Fatalf("page 1 = %d items cursor=%q", len(page.Items), page.NextCursor)
	}
	next, err := f.mgr.Jobs(context.Background(), f.owner, connection.ID, contract.ListQuery{Limit: 2, Cursor: page.NextCursor})
	if err != nil {
		t.Fatalf("Jobs page 2: %v", err)
	}
	if len(next.Items) != 1 || next.NextCursor != "" {
		t.Fatalf("page 2 = %d items cursor=%q", len(next.Items), next.NextCursor)
	}
	connections, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil || len(connections.Items) != 1 || connections.Items[0].ID != connection.ID {
		t.Fatalf("Connections = %v, %v", connections, err)
	}
	if _, err := f.mgr.Jobs(context.Background(), f.owner, connection.ID, contract.ListQuery{Limit: 1000}); err == nil {
		t.Fatal("oversized page limit unexpectedly accepted")
	}
}

func TestOwnerGenerationAndRevokeIsolation(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	other := contract.Owner{Principal: "principal-2", ServerGeneration: f.owner.ServerGeneration}
	if _, err := f.mgr.JobStatus(context.Background(), other, contract.JobID("00000000000000000000000000000000")); err == nil {
		t.Fatal("foreign owner lookup unexpectedly succeeded")
	}
	stale := contract.Owner{Principal: f.owner.Principal, ServerGeneration: "stale-generation"}
	_, err := f.mgr.Connections(context.Background(), stale, contract.ListQuery{})
	expectFault(t, err, "generation_changed")
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	if err := f.mgr.Revoke(context.Background(), f.owner.Principal); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// Revocation denies further owner-bound reads, so observe the retained
	// record directly rather than through JobStatus.
	waitFor(t, 5*time.Second, "revoked job terminal", func() bool {
		f.mgr.mu.Lock()
		defer f.mgr.mu.Unlock()
		job := f.mgr.jobs[running.ID]
		return job != nil && terminalState(job.state)
	})
	f.mgr.mu.Lock()
	stoppedState := f.mgr.jobs[running.ID].state
	f.mgr.mu.Unlock()
	if stoppedState != "interrupted" && stoppedState != "cancelled" {
		t.Fatalf("revoked running job state = %q", stoppedState)
	}
	if _, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{}); err == nil {
		t.Fatal("revoked principal still lists connections")
	}
	_, err = f.mgr.Connect(context.Background(), f.call(), contract.TargetSelection{TargetID: f.target.ID})
	expectFault(t, err, "not_found")
	_ = connection
}

func TestInvalidOpaqueIdentifiers(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	if _, err := f.mgr.Reconnect(context.Background(), f.call(), contract.ConnectionID("short")); err == nil {
		t.Fatal("short connection id accepted")
	}
	if _, err := f.mgr.JobStatus(context.Background(), f.owner, contract.JobID("ABC")); err == nil {
		t.Fatal("uppercase job id accepted")
	}
	if _, err := f.mgr.Resume(context.Background(), f.call(), f.conn.ID, nil); err == nil {
		t.Fatal("empty resume list accepted")
	}
}

func TestCommandUploadForwarding(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	begin, err := f.mgr.BeginCommandUpload(context.Background(), f.call(), connection.ID, int64(len("tag upload")), [32]byte{})
	if err != nil {
		t.Fatalf("BeginCommandUpload: %v", err)
	}
	chunk, err := f.mgr.CommandUploadChunk(context.Background(), f.call(), contract.UploadChunk{ID: begin.ID, Offset: 0, Data: []byte("tag upload")})
	if err != nil {
		t.Fatalf("CommandUploadChunk: %v", err)
	}
	if chunk.Length != int64(len("tag upload")) {
		t.Fatalf("chunk receipt = %+v", chunk)
	}
	committed, err := f.mgr.CommitCommandUpload(context.Background(), f.call(), begin.ID)
	if err != nil || committed.State != "committed" {
		t.Fatalf("CommitCommandUpload = %+v, %v", committed, err)
	}
	status, err := f.mgr.CommandUploadStatus(context.Background(), f.owner, begin.ID)
	if err != nil || status.AcceptedBytes != int64(len("tag upload")) {
		t.Fatalf("CommandUploadStatus = %+v, %v", status, err)
	}
	uploadID := begin.ID
	info, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{ConnectionID: connection.ID, UploadID: &uploadID})
	if err != nil {
		t.Fatalf("Execute upload: %v", err)
	}
	done := f.waitTerminal(info.ID)
	if done.State != "completed" {
		t.Fatalf("upload job state = %q fault=%+v", done.State, done.Fault)
	}
	if got := string(f.outs.lastWriter().block(0)); got != "upload\n" {
		t.Fatalf("upload stdout = %q", got)
	}
	if claims := f.ins.claimed; claims != 1 {
		t.Fatalf("claims = %d, want 1", claims)
	}
}

func TestNewManagerRejectsIncompleteDependencies(t *testing.T) {
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := NewManager(context.Background(), Options{Generation: "g"}, Dependencies{}); err == nil {
		t.Fatal("nil lifecycle accepted")
	}
	if _, err := NewManager(life, Options{}, Dependencies{}); err == nil {
		t.Fatal("empty generation accepted")
	}
	_, err := NewManager(life, Options{Generation: "g"}, Dependencies{})
	if err == nil {
		t.Fatal("missing ports accepted")
	}
}

func TestContextCancellationBeforeConnect(t *testing.T) {
	f := newFixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.mgr.Connect(ctx, f.call(), contract.TargetSelection{TargetID: f.target.ID})
	expectFault(t, err, "cancelled")
	if !errors.Is(err, err) {
		t.Fatal("unreachable")
	}
	f.assertNoDownstream(t)
}

func TestOptionFieldSurface(t *testing.T) {
	options := Options{Limits: defaultFixtureLimits(), Generation: "generation"}
	dependencies := Dependencies{
		Authorizer:  &fakeAuthorizer{},
		Credentials: &fakeCredentials{},
		Outputs:     &fakeOutputs{},
		Inputs:      newFakeInputs(&eventLog{}),
		Resolver:    &fakeResolver{},
		Dialer:      &fakeDialer{},
		Clock:       realClock{},
		NewID:       (&seqID{}).New,
		Jitter:      func(time.Duration) time.Duration { return 0 },
	}
	if options.Generation != "generation" || dependencies.Authorizer == nil {
		t.Fatal("option surface changed")
	}
	_ = xssh.TerminalModes{}
}
