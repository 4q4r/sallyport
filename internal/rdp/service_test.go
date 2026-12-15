package rdp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/access"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

type fakeAuthorizer struct {
	mu      sync.Mutex
	targets map[contract.TargetID]contract.Target
	grants  map[contract.PrincipalID]map[contract.ToolName]bool
	creds   map[contract.TargetID]contract.CredentialSource
	checks  int
}

func (a *fakeAuthorizer) Resolve(_ context.Context, owner contract.Owner, sel contract.TargetSelection, tool contract.ToolName) (contract.Target, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	target, ok := a.targets[sel.TargetID]
	if !ok || !a.grants[owner.Principal][tool] {
		return contract.Target{}, fmt.Errorf("target %q not found for %s", sel.TargetID, tool)
	}
	return target, nil
}

func (a *fakeAuthorizer) Check(_ context.Context, owner contract.Owner, binding contract.Binding, tool contract.ToolName) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.checks++
	if !a.grants[owner.Principal][tool] {
		return fmt.Errorf("%s is not granted to %s", tool, owner.Principal)
	}
	if binding.Owner.Principal != owner.Principal {
		return errors.New("binding owner mismatch")
	}
	return nil
}

func (a *fakeAuthorizer) Credential(_ context.Context, owner contract.Owner, target contract.Target) (contract.CredentialSource, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	source, ok := a.creds[target.ID]
	if !ok {
		return contract.CredentialSource{}, errors.New("no credential for target")
	}
	if !a.grants[owner.Principal][contract.ToolName("rdp_shell")] &&
		!a.grants[owner.Principal][contract.ToolName("rdp_wait")] {
		return contract.CredentialSource{}, errors.New("credentials are not granted")
	}
	return source, nil
}

func (a *fakeAuthorizer) checkCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.checks
}

type fakeCredentials struct {
	mu       sync.Mutex
	acquires int
	material contract.SecretMaterial
}

type fakeLease struct {
	parent *fakeCredentials
	closed bool
}

func (l *fakeLease) Material() contract.SecretMaterial { return l.parent.material }
func (l *fakeLease) Close() error {
	l.parent.mu.Lock()
	defer l.parent.mu.Unlock()
	if l.closed {
		return errors.New("lease closed twice")
	}
	l.closed = true
	return nil
}

func (c *fakeCredentials) Acquire(context.Context, contract.CredentialSource) (SecretLease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acquires++
	return &fakeLease{parent: c}, nil
}

func (c *fakeCredentials) acquireCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acquires
}

func ownerOf(principal string) contract.Owner {
	return contract.Owner{Principal: contract.PrincipalID(principal), ServerGeneration: "gen-1"}
}

// fixtureTargetRef returns a plausible issued handle (32 lowercase hex) so a
// configured ref is never rejected by shape alone: echoing one must be caught
// by the echo and set-membership assertions, not by validOpaqueID.
func fixtureTargetRef(id contract.TargetID) contract.TargetRef {
	sum := sha256.Sum256([]byte("rdp-fixture:" + string(id)))
	return contract.TargetRef(hex.EncodeToString(sum[:16]))
}

func remoteTestTarget(id contract.TargetID, tools ...contract.ToolName) contract.Target {
	return contract.Target{
		ID:            id,
		Ref:           fixtureTargetRef(id),
		Protocol:      contract.Protocol("rdp"),
		Mode:          contract.TargetMode("remote"),
		Host:          "127.0.0.1",
		Port:          3389,
		Username:      "operator",
		CredentialRef: "cred-1",
		Tools:         tools,
		Agent:         contract.AgentOptions{Disabled: true},
	}
}

// localTestTarget is a policy-legal local profile: access.Policy rejects a
// local target that carries remote identity, outbound-session, agent or trust
// settings (internal/access/policy.go:137-146).
func localTestTarget(id contract.TargetID, tools ...contract.ToolName) contract.Target {
	return contract.Target{
		ID:       id,
		Ref:      fixtureTargetRef(id),
		Protocol: contract.Protocol("rdp"),
		Mode:     contract.TargetMode("local"),
		Tools:    tools,
	}
}

func newFacade(t *testing.T, targets []contract.Target, grants map[contract.PrincipalID]map[contract.ToolName]bool) (*Service, *fakeAuthorizer, *fakeCredentials) {
	return newFacadeWithLimits(t, targets, grants, contract.RDPLimits{
		MaxPendingTasks: 8,
		MaxTaskHistory:  16,
		ConnectTimeout:  100 * time.Millisecond,
		ToolTimeout:     time.Second,
		ToolTimeoutMax:  5 * time.Second,
		ShellTimeout:    2 * time.Second,
		ShellTimeoutMax: 5 * time.Second,
	})
}

func newFacadeWithLimits(t *testing.T, targets []contract.Target, grants map[contract.PrincipalID]map[contract.ToolName]bool, rdplimits contract.RDPLimits) (*Service, *fakeAuthorizer, *fakeCredentials) {
	t.Helper()
	authorizer := &fakeAuthorizer{
		targets: map[contract.TargetID]contract.Target{},
		grants:  grants,
		creds:   map[contract.TargetID]contract.CredentialSource{},
	}
	for _, target := range targets {
		authorizer.targets[target.ID] = target
		authorizer.creds[target.ID] = contract.CredentialSource{Ref: target.CredentialRef, Kind: "rdp_password"}
	}
	credentials := &fakeCredentials{material: contract.SecretMaterial{Kind: "rdp_password", Password: []byte("secret")}}
	svc, err := NewService(context.Background(), Options{
		Mode:       contract.ProcessMode("serve"),
		Generation: "gen-1",
		Limits: contract.Limits{
			MaxArgumentBytes: 1 << 20,
			RDP:              rdplimits,
		},
	}, Dependencies{Authorizer: authorizer, Credentials: credentials})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the service: %v", err)
		}
	})
	return svc, authorizer, credentials
}

func waitArgs(seconds float64) toolargs.WaitArgs {
	return toolargs.WaitArgs{Seconds: toolargs.Optional[float64]{Present: true, Value: seconds}}
}

func TestOpenLocalTargetCarriesNoRemoteIdentity(t *testing.T) {
	svc, authorizer, credentials := newFacade(t,
		[]contract.Target{localTestTarget("local-1", "rdp_wait", "rdp_get_system_info")},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true, "rdp_get_system_info": true},
		})
	call := callFor(ownerOf("alice"))

	info, err := svc.OpenLocalTarget(context.Background(), call, "local-1")
	if err != nil {
		t.Fatal(err)
	}
	if !validOpaqueID(string(info.Ref)) {
		t.Fatalf("local target ref %q is not a public handle", info.Ref)
	}
	if info.Binding.ConnectionID != "" || info.Binding.LocalTargetRef != info.Ref {
		t.Fatalf("local binding = %+v", info.Binding)
	}
	if credentials.acquireCount() != 0 {
		t.Fatalf("opening a local target acquired %d credential(s)", credentials.acquireCount())
	}
	if authorizer.checkCount() != 0 {
		t.Fatal("opening a local target performed a tool check")
	}

	reply, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:      "rdp_wait",
		Endpoint:  contract.Endpoint{LocalTargetRef: info.Ref},
		Arguments: waitArgs(0.001),
	})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Task == nil || reply.Task.Binding.LocalTargetRef != info.Ref {
		t.Fatalf("reply task = %+v, want the local target binding", reply.Task)
	}
	if len(reply.Inline) != 1 || reply.Inline[0].Kind != contract.BlockKind("text") {
		t.Fatalf("reply inline = %+v", reply.Inline)
	}
	if reply.Task.Binding.ConnectionID != "" {
		t.Fatalf("a local task carries a fake remote connection: %+v", reply.Task.Binding)
	}

	if page, err := svc.Connections(context.Background(), call.Owner, contract.ListQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("local targets appeared in Connections: %+v, %v", page, err)
	}
	tasks, err := svc.TaskStatus(context.Background(), call.Owner, contract.TaskQuery{
		Endpoint: contract.Endpoint{LocalTargetRef: info.Ref},
	})
	if err != nil || len(tasks.Items) != 1 {
		t.Fatalf("local task history = %+v, %v", tasks, err)
	}
	if credentials.acquireCount() != 0 {
		t.Fatal("invoking a local wait dialed or acquired a remote credential")
	}

	if _, err := svc.Connect(context.Background(), call, "local-1"); err == nil || !strings.Contains(err.Error(), "not a remote RDP profile") {
		t.Fatalf("Connect(local) = %v, want a profile error", err)
	}
	if _, err := svc.OpenLocalTarget(context.Background(), call, "missing"); err == nil {
		t.Fatal("a missing target was accepted")
	}
}

// A local target is the standalone case of IF-1: the process has one actual
// generation, so its public binding carries that generation as both the
// controller's and the agent's. The projection a client receives is the one
// under test, not the private binding it was built from.
func TestLocalTargetBindingPublishesTheStandaloneGeneration(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{localTestTarget("local-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	call := callFor(ownerOf("alice"))
	generation := string(svc.opts.Generation)

	info, err := svc.OpenLocalTarget(context.Background(), call, "local-1")
	if err != nil {
		t.Fatal(err)
	}
	if info.Binding.ServerGeneration != svc.opts.Generation || info.Binding.AgentGeneration != svc.opts.Generation {
		t.Fatalf("local binding generations = (server %q, agent %q), want both %q",
			info.Binding.ServerGeneration, info.Binding.AgentGeneration, generation)
	}
	raw, err := json.Marshal(info.Binding)
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		Server string `json:"server_generation"`
		Agent  string `json:"agent_generation"`
	}
	if err := json.Unmarshal(raw, &published); err != nil {
		t.Fatal(err)
	}
	if published.Server != generation || published.Agent != generation {
		t.Fatalf("published generations = (server %q, agent %q), want both %q (json %s)",
			published.Server, published.Agent, generation, raw)
	}

	// A task created after the open copies the endpoint binding, so the pair
	// survives into inline replies and task-status pages.
	reply, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:      "rdp_wait",
		Endpoint:  contract.Endpoint{LocalTargetRef: info.Ref},
		Arguments: waitArgs(0.001),
	})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Task == nil {
		t.Fatal("a local wait returned no task")
	}
	if reply.Task.Binding.ServerGeneration != svc.opts.Generation || reply.Task.Binding.AgentGeneration != svc.opts.Generation {
		t.Fatalf("inline task generations = (server %q, agent %q), want both %q",
			reply.Task.Binding.ServerGeneration, reply.Task.Binding.AgentGeneration, generation)
	}
	page, err := svc.TaskStatus(context.Background(), call.Owner, contract.TaskQuery{
		Endpoint: contract.Endpoint{LocalTargetRef: info.Ref},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("task history = %+v", page.Items)
	}
	if page.Items[0].Binding.ServerGeneration != svc.opts.Generation || page.Items[0].Binding.AgentGeneration != svc.opts.Generation {
		t.Fatalf("status task generations = (server %q, agent %q), want both %q",
			page.Items[0].Binding.ServerGeneration, page.Items[0].Binding.AgentGeneration, generation)
	}
}

// A remote connection has no agent until one attaches, so its agent generation
// must stay empty while the controller generation is already known.
func TestConnectLeavesAgentGenerationEmptyUntilAnAgentAttaches(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	call := callFor(ownerOf("alice"))

	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	if info.Binding.ServerGeneration != svc.opts.Generation {
		t.Fatalf("remote server generation = %q, want %q", info.Binding.ServerGeneration, svc.opts.Generation)
	}
	if info.Binding.AgentGeneration != "" {
		t.Fatalf("remote agent generation = %q, want empty until an agent attaches", info.Binding.AgentGeneration)
	}
}

func TestConnectSelectsTheRemoteProfileAndRoutesCapabilities(t *testing.T) {
	svc, authorizer, credentials := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait", "rdp_shell")},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true, "rdp_shell": true},
			"bob":   {"rdp_wait": true},
		})
	call := callFor(ownerOf("alice"))

	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	if !validOpaqueID(string(info.ID)) {
		t.Fatalf("connection id %q is not a public handle", info.ID)
	}
	if info.Binding.ConnectionID != info.ID || info.Binding.TargetID != "remote-1" {
		t.Fatalf("connection binding = %+v", info.Binding)
	}
	if credentials.acquireCount() != 1 {
		t.Fatalf("credential acquisitions = %d, want 1", credentials.acquireCount())
	}

	page, err := svc.Connections(context.Background(), call.Owner, contract.ListQuery{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != info.ID {
		t.Fatalf("owner connections = %+v, %v", page, err)
	}
	if other, err := svc.Connections(context.Background(), ownerOf("bob"), contract.ListQuery{}); err != nil || len(other.Items) != 0 {
		t.Fatalf("another principal saw connections: %+v, %v", other, err)
	}
	if _, err := svc.CloseConnection(context.Background(), callFor(ownerOf("bob")), info.ID); err == nil {
		t.Fatal("a foreign principal closed the connection")
	}

	reply, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:      "rdp_wait",
		Endpoint:  contract.Endpoint{ConnectionID: info.ID},
		Arguments: waitArgs(0.001),
	})
	if err != nil || reply.Task == nil || reply.Task.Binding.ConnectionID != info.ID {
		t.Fatalf("wait reply = %+v, %v", reply, err)
	}
	if authorizer.checkCount() == 0 {
		t.Fatal("the facade never asked the authorizer about the invocation")
	}

	_, err = svc.Invoke(context.Background(), call, toolargs.RDPRequest{
		Name:      "rdp_shell",
		Endpoint:  contract.Endpoint{ConnectionID: info.ID},
		Arguments: toolargs.ShellArgs{Command: "whoami"},
	})
	if err == nil || !strings.Contains(err.Error(), "needs the in-session agent") {
		t.Fatalf("agent capability without an agent = %v", err)
	}

	closed, err := svc.CloseConnection(context.Background(), call, info.ID)
	if err != nil || closed.State != contract.State("completed") {
		t.Fatalf("close = %+v, %v", closed, err)
	}
	if page, err := svc.Connections(context.Background(), call.Owner, contract.ListQuery{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("closed connection remained listed: %+v, %v", page, err)
	}
}

func TestTwoPrincipalsSeeOnlyTheirOwnTasks(t *testing.T) {
	target := remoteTestTarget("remote-1", "rdp_wait")
	svc, _, _ := newFacade(t, []contract.Target{target},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true},
			"bob":   {"rdp_wait": true},
		})
	alice := callFor(ownerOf("alice"))
	bob := callFor(ownerOf("bob"))

	aliceInfo, err := svc.Connect(context.Background(), alice, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	bobInfo, err := svc.Connect(context.Background(), bob, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	if aliceInfo.ID == bobInfo.ID {
		t.Fatal("two principals shared one connection identity")
	}

	aliceReply, err := svc.Invoke(context.Background(), alice, toolargs.RDPRequest{
		Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: aliceInfo.ID}, Arguments: waitArgs(0.001),
	})
	if err != nil {
		t.Fatal(err)
	}
	bobReply, err := svc.Invoke(context.Background(), bob, toolargs.RDPRequest{
		Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: bobInfo.ID}, Arguments: waitArgs(0.001),
	})
	if err != nil {
		t.Fatal(err)
	}
	if aliceReply.Task.ID == bobReply.Task.ID {
		t.Fatal("two principals shared one task id")
	}

	alicePage, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{
		Endpoint: contract.Endpoint{ConnectionID: aliceInfo.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(alicePage.Items) != 1 || alicePage.Items[0].ID != aliceReply.Task.ID {
		t.Fatalf("alice history = %+v", alicePage)
	}
	bobPage, err := svc.TaskStatus(context.Background(), bob.Owner, contract.TaskQuery{
		Endpoint: contract.Endpoint{ConnectionID: bobInfo.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bobPage.Items) != 1 || bobPage.Items[0].ID != bobReply.Task.ID {
		t.Fatalf("bob history = %+v", bobPage)
	}

	if _, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{TaskID: bobReply.Task.ID}); err == nil {
		t.Fatal("alice read bob's task by id")
	}
	if _, err := svc.CancelTask(context.Background(), alice, bobReply.Task.ID); err == nil {
		t.Fatal("alice cancelled bob's task")
	}
	if _, err := svc.CancelTask(context.Background(), alice, "raw-agent-id"); err == nil {
		t.Fatal("a raw task id was forwarded")
	}
	if _, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{TaskID: "raw-agent-id"}); err == nil {
		t.Fatal("a raw task id was looked up")
	}
	if _, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{
		Endpoint: contract.Endpoint{ConnectionID: "raw"},
	}); err == nil {
		t.Fatal("a raw endpoint handle was accepted")
	}
	if _, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{
		TaskID:   aliceReply.Task.ID,
		Endpoint: contract.Endpoint{ConnectionID: aliceInfo.ID},
	}); err == nil {
		t.Fatal("a specific task id accepted a redundant endpoint selector")
	}

	running, err := svc.RunningTasks(context.Background(), alice.Owner, contract.Endpoint{ConnectionID: aliceInfo.ID}, contract.ListQuery{})
	if err != nil || len(running.Items) != 0 {
		t.Fatalf("running tasks = %+v, %v", running, err)
	}
	// History and running are scoped to one explicit endpoint; an empty
	// selector must be rejected rather than aggregating every owner endpoint.
	if _, err := svc.TaskStatus(context.Background(), alice.Owner, contract.TaskQuery{}); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("unscoped history = %v, want the selector error", err)
	}
	if _, err := svc.RunningTasks(context.Background(), alice.Owner, contract.Endpoint{}, contract.ListQuery{}); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("unscoped running = %v, want the selector error", err)
	}
}

// A cursor this window no longer recognizes is a stale page, not a silent
// restart at page one. A valid cursor still advances by one.
func TestPaginateTasksRejectsAnUnknownCursor(t *testing.T) {
	items := []contract.TaskInfo{
		{ID: contract.TaskID(strings.Repeat("a", 32))},
		{ID: contract.TaskID(strings.Repeat("b", 32))},
	}
	page, err := paginateTasks(items, contract.ListQuery{Cursor: contract.Cursor(items[0].ID), Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ID != items[1].ID {
		t.Fatalf("cursor page = %+v", page)
	}

	_, err = paginateTasks(items, contract.ListQuery{Cursor: contract.Cursor(strings.Repeat("c", 32))})
	if err == nil {
		t.Fatal("an unknown cursor was accepted")
	}
	var stale interface{ ErrorCode() contract.ErrorCode }
	if !errors.As(err, &stale) || stale.ErrorCode() != "cursor_reclaimed" {
		t.Fatalf("unknown cursor = %v, want the cursor_reclaimed code", err)
	}
}

func TestInvokeValidatesBeforeAnyEndpointOrSecret(t *testing.T) {
	svc, _, credentials := newFacade(t, nil, nil)
	call := callFor(ownerOf("alice"))

	for name, req := range map[string]toolargs.RDPRequest{
		"unknown name":     {Name: "rdp_nope", Arguments: toolargs.EmptyArgs{}},
		"wrong type":       {Name: "rdp_wait", Arguments: toolargs.EmptyArgs{}, Endpoint: contract.Endpoint{ConnectionID: contract.ConnectionID(strings.Repeat("a", 32))}},
		"missing selector": {Name: "rdp_wait", Arguments: waitArgs(0.001)},
		"raw selector":     {Name: "rdp_wait", Arguments: waitArgs(0.001), Endpoint: contract.Endpoint{ConnectionID: "raw"}},
		"both selectors":   {Name: "rdp_wait", Arguments: waitArgs(0.001), Endpoint: contract.Endpoint{ConnectionID: contract.ConnectionID(strings.Repeat("a", 32)), LocalTargetRef: contract.LocalTargetRef(strings.Repeat("b", 32))}},
	} {
		if _, err := svc.Invoke(context.Background(), call, req); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if credentials.acquireCount() != 0 {
		t.Fatal("validation touched credentials")
	}
	svc.mu.Lock()
	endpoints := len(svc.endpoints)
	svc.mu.Unlock()
	if endpoints != 0 {
		t.Fatalf("validation created %d endpoint(s)", endpoints)
	}
}

func TestServiceCloseCancelsAnActiveTask(t *testing.T) {
	svc, _, _ := newFacade(t,
		[]contract.Target{remoteTestTarget("remote-1", "rdp_wait")},
		map[contract.PrincipalID]map[contract.ToolName]bool{"alice": {"rdp_wait": true}})
	call := callFor(ownerOf("alice"))
	info, err := svc.Connect(context.Background(), call, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.Invoke(context.Background(), call, toolargs.RDPRequest{
			Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: info.ID}, Arguments: waitArgs(30),
		})
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		running, err := svc.RunningTasks(context.Background(), call.Owner, contract.Endpoint{ConnectionID: info.ID}, contract.ListQuery{})
		if err == nil && len(running.Items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the task never started: %+v, %v", running, err)
		}
		time.Sleep(time.Millisecond)
	}
	if err := svc.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		// Close cancels the call; the exact wrap is not important, but a
		// successful completion after Close would mean cancellation was lost.
		if err == nil {
			t.Fatal("the active task completed cleanly after Service.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Service.Close did not cancel the active task")
	}
}

func TestServiceCloseStopsAServedAgentChannel(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	stream := newFakeStream()
	stream.blockRead = true
	stream.readEntered = make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- svc.ServeAgentChannel(context.Background(), stream, testBuild) }()
	select {
	case <-stream.readEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("the agent never started")
	}
	closed := make(chan error, 1)
	go func() { closed <- svc.Close(context.Background()) }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Service.Close did not join the served channel")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve after Service.Close = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the serve call survived Service.Close")
	}
	if stream.closeCount() != 1 {
		t.Fatalf("closes = %d, want exactly 1", stream.closeCount())
	}
}

func TestAgentEndpointBindsStateToItsChannel(t *testing.T) {
	svc := agentService(t, contract.ProcessMode("agent"), 0)
	ep, err := svc.newAgentEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	_, task, err := ep.invoke(context.Background(), allowEffect, "rdp_wait", "Wait", arguments{"seconds": 0.001}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !validOpaqueID(string(ep.binding.ConnectionID)) {
		t.Fatalf("agent connection id %q is not a public handle", ep.binding.ConnectionID)
	}
	if task.Binding.ConnectionID != ep.binding.ConnectionID {
		t.Fatalf("agent task binding = %+v", task.Binding)
	}
	if task.Binding.AgentGeneration != svc.opts.Generation {
		t.Fatalf("agent task generation = %q, want %q", task.Binding.AgentGeneration, svc.opts.Generation)
	}
	if task.Binding.ServerGeneration != svc.opts.Generation {
		t.Fatalf("agent task server generation = %q", task.Binding.ServerGeneration)
	}
}

// A task waiting on the shared desktop lock must be cancellable: the cancel
// hook is installed in the same critical section that publishes the task, so a
// queued task cannot be stranded for the whole acquire timeout.
func TestCancelTaskUnblocksAQueuedDesktopTask(t *testing.T) {
	target := remoteTestTarget("remote-1", "rdp_wait")
	svc, _, _ := newFacade(t, []contract.Target{target},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true},
			"bob":   {"rdp_wait": true},
		})
	alice := callFor(ownerOf("alice"))
	bob := callFor(ownerOf("bob"))
	aliceInfo, err := svc.Connect(context.Background(), alice, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	bobInfo, err := svc.Connect(context.Background(), bob, "remote-1")
	if err != nil {
		t.Fatal(err)
	}

	aliceDone := make(chan struct{})
	go func() {
		defer close(aliceDone)
		_, _ = svc.Invoke(context.Background(), alice, toolargs.RDPRequest{
			Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: aliceInfo.ID}, Arguments: waitArgs(30),
		})
	}()
	waitForRunning(t, svc, alice.Owner, aliceInfo.ID)

	bobDone := make(chan error, 1)
	go func() {
		_, err := svc.Invoke(context.Background(), bob, toolargs.RDPRequest{
			Name: "rdp_wait", Endpoint: contract.Endpoint{ConnectionID: bobInfo.ID}, Arguments: waitArgs(30),
		})
		bobDone <- err
	}()
	var bobTask contract.TaskID
	deadline := time.Now().Add(2 * time.Second)
	for bobTask == "" {
		page, err := svc.RunningTasks(context.Background(), bob.Owner, contract.Endpoint{ConnectionID: bobInfo.ID}, contract.ListQuery{})
		if err == nil && len(page.Items) == 1 {
			bobTask = page.Items[0].ID
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bob's task never appeared: %+v, %v", page, err)
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := svc.CancelTask(context.Background(), bob, bobTask); err != nil {
		t.Fatalf("cancel queued task = %v", err)
	}
	select {
	case err := <-bobDone:
		if err != nil {
			t.Fatalf("queued task after cancel = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelling a queued desktop task did not unblock it")
	}
}

func waitForRunning(t *testing.T, svc *Service, owner contract.Owner, id contract.ConnectionID) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		page, err := svc.RunningTasks(context.Background(), owner, contract.Endpoint{ConnectionID: id}, contract.ListQuery{})
		if err == nil && len(page.Items) == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the task never started: %+v, %v", page, err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestConnectionAdmissionIsBounded(t *testing.T) {
	target := remoteTestTarget("remote-1", "rdp_wait")
	svc, _, _ := newFacadeWithLimits(t, []contract.Target{target},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true},
			"bob":   {"rdp_wait": true},
		}, contract.RDPLimits{MaxConnections: 1, MaxPendingTasks: 8, MaxTaskHistory: 16, ToolTimeoutMax: time.Second})
	alice := callFor(ownerOf("alice"))
	bob := callFor(ownerOf("bob"))

	first, err := svc.Connect(context.Background(), alice, "remote-1")
	if err != nil {
		t.Fatal(err)
	}
	// The same owner's second Connect is the same endpoint, not a new slot.
	if again, err := svc.Connect(context.Background(), alice, "remote-1"); err != nil || again.ID != first.ID {
		t.Fatalf("repeated connect = %+v, %v", again, err)
	}
	if _, err := svc.Connect(context.Background(), bob, "remote-1"); err == nil || !strings.Contains(err.Error(), "connection limit") {
		t.Fatalf("second connection = %v, want a bounded admission error", err)
	}
	if _, err := svc.CloseConnection(context.Background(), alice, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Connect(context.Background(), bob, "remote-1"); err != nil {
		t.Fatalf("connect after release = %v", err)
	}
}

// IF-1: target_ref is an opaque handle issued by the owning manager after
// authorization, never configuration. The policy returns the configured profile,
// so both RDP binding paths install their own handle before the snapshot is
// published, and the snapshot and the published handle must name the same ref.
func TestRDPBindingsCarryAnIssuedTargetRef(t *testing.T) {
	remoteOne := remoteTestTarget("remote-1", "rdp_wait")
	remoteTwo := remoteTestTarget("remote-2", "rdp_wait")
	local := localTestTarget("local-1", "rdp_wait")
	// Every fixture carries a distinct configured ref, and each ref is itself a
	// plausible issued handle: a shape-conditional echo must not survive just
	// because the configured value looks unlike a handle.
	configured := []contract.TargetRef{remoteOne.Ref, remoteTwo.Ref, local.Ref}
	for i, ref := range configured {
		if !validOpaqueID(string(ref)) {
			t.Fatalf("configured ref %q is not a plausible issued handle", ref)
		}
		if ref == "" || slices.Contains(configured[:i], ref) {
			t.Fatalf("configured refs are not distinct and non-empty: %v", configured)
		}
	}
	svc, _, _ := newFacade(t, []contract.Target{remoteOne, remoteTwo, local},
		map[contract.PrincipalID]map[contract.ToolName]bool{
			"alice": {"rdp_wait": true},
			"bob":   {"rdp_wait": true},
		})
	alice := callFor(ownerOf("alice"))
	bob := callFor(ownerOf("bob"))

	// IF-1 and per-connection uniqueness: the same remote target authorized for
	// two principals must issue two live, distinct handles. A ref derived from
	// the target alone survives one connection but fails here.
	remote := make(map[contract.TargetID][2]contract.ConnectionInfo, 2)
	for _, target := range []contract.Target{remoteOne, remoteTwo} {
		first, err := svc.Connect(context.Background(), alice, target.ID)
		if err != nil {
			t.Fatal(err)
		}
		second, err := svc.Connect(context.Background(), bob, target.ID)
		if err != nil {
			t.Fatalf("second principal connect to %q: %v", target.ID, err)
		}
		for _, info := range []contract.ConnectionInfo{first, second} {
			ref := info.Binding.TargetRef
			if !validOpaqueID(string(ref)) {
				t.Fatalf("remote target_ref %q is not a server-issued handle", ref)
			}
			if ref == target.Ref {
				t.Fatalf("remote target_ref %q echoed the configured ref", ref)
			}
			if slices.Contains(configured, ref) {
				t.Fatalf("remote target_ref %q matches a configured ref", ref)
			}
			if string(ref) == string(info.Binding.ConnectionID) {
				t.Fatalf("remote target_ref %q reused the connection id", ref)
			}
		}
		if first.Binding.TargetRef == second.Binding.TargetRef {
			t.Fatalf("two principals on %q shared target_ref %q", target.ID, first.Binding.TargetRef)
		}
		remote[target.ID] = [2]contract.ConnectionInfo{first, second}
	}
	seen := make(map[contract.TargetRef]contract.TargetID, 4)
	for _, target := range []contract.Target{remoteOne, remoteTwo} {
		for _, info := range remote[target.ID] {
			ref := info.Binding.TargetRef
			if other, ok := seen[ref]; ok {
				t.Fatalf("connections to %q and %q shared target_ref %q", other, target.ID, ref)
			}
			seen[ref] = target.ID
		}
	}
	svc.mu.Lock()
	remoteSnapshots := make(map[contract.ConnectionID]contract.Binding, 4)
	for _, target := range []contract.Target{remoteOne, remoteTwo} {
		for _, info := range remote[target.ID] {
			remoteSnapshots[info.ID] = svc.byConnection[info.ID].binding
		}
	}
	svc.mu.Unlock()
	for _, target := range []contract.Target{remoteOne, remoteTwo} {
		for _, info := range remote[target.ID] {
			snapshot := remoteSnapshots[info.ID]
			if snapshot.TargetRef != info.Binding.TargetRef || snapshot.Target.Ref != snapshot.TargetRef {
				t.Fatalf("remote binding snapshot %+v disagrees with published ref %q", snapshot, info.Binding.TargetRef)
			}
		}
	}

	localOne, err := svc.OpenLocalTarget(context.Background(), alice, "local-1")
	if err != nil {
		t.Fatal(err)
	}
	localTwo, err := svc.OpenLocalTarget(context.Background(), alice, "local-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range []contract.LocalTargetInfo{localOne, localTwo} {
		if !validOpaqueID(string(info.Binding.TargetRef)) {
			t.Fatalf("local target_ref %q is not a server-issued handle", info.Binding.TargetRef)
		}
		if info.Binding.TargetRef == local.Ref {
			t.Fatalf("local target_ref %q echoed the configured ref", info.Binding.TargetRef)
		}
		if slices.Contains(configured, info.Binding.TargetRef) {
			t.Fatalf("local target_ref %q matches a configured ref", info.Binding.TargetRef)
		}
		// target_ref names the accepted target snapshot; local_target_ref names
		// the acquired endpoint. They are distinct handle namespaces.
		if string(info.Binding.TargetRef) == string(info.Binding.LocalTargetRef) {
			t.Fatalf("local target_ref %q reused the local endpoint handle", info.Binding.TargetRef)
		}
	}
	if localOne.Binding.TargetRef == localTwo.Binding.TargetRef {
		t.Fatalf("two local opens shared target_ref %q", localOne.Binding.TargetRef)
	}

	svc.mu.Lock()
	snapshot := svc.byLocal[localOne.Ref].binding
	svc.mu.Unlock()
	if snapshot.TargetRef != localOne.Binding.TargetRef || snapshot.Target.Ref != snapshot.TargetRef {
		t.Fatalf("binding snapshot %+v disagrees with published ref %q", snapshot, localOne.Binding.TargetRef)
	}

	if _, err := svc.Invoke(context.Background(), alice, toolargs.RDPRequest{
		Name:      "rdp_wait",
		Endpoint:  contract.Endpoint{LocalTargetRef: contract.LocalTargetRef(strings.Repeat("a", 32))},
		Arguments: waitArgs(0.001),
	}); err == nil {
		t.Fatal("an unknown local target handle was accepted")
	}
}

// TestRDPBindingsThroughTheAccessPolicyCarryAnIssuedTargetRef drives the same
// invariant through the real authorization policy, so the fixture cannot pass
// on a profile shape that access.NewPolicy rejects.
func TestRDPBindingsThroughTheAccessPolicyCarryAnIssuedTargetRef(t *testing.T) {
	policy, err := access.NewPolicy(contract.AccessPolicy{
		LocalPrincipal: "local",
		Credentials:    []contract.CredentialSource{{Ref: "cred-1", Kind: "rdp_password", PasswordFile: "/dev/null"}},
		Targets: []contract.Target{
			remoteTestTarget("remote-1", "rdp_wait"),
			localTestTarget("local-1", "rdp_wait"),
		},
		Grants: []contract.Grant{{
			Principal:   "alice",
			Targets:     []contract.TargetID{"remote-1"},
			Tools:       []contract.ToolName{"rdp_wait"},
			Credentials: []contract.CredentialRef{"cred-1"},
		}},
	})
	if err != nil {
		t.Fatalf("building the access policy: %v", err)
	}
	credentials := &fakeCredentials{material: contract.SecretMaterial{Kind: "rdp_password", Password: []byte("secret")}}
	svc, err := NewService(context.Background(), Options{
		Mode:       contract.ProcessMode("serve"),
		Generation: "gen-1",
		Limits: contract.Limits{
			MaxArgumentBytes: 1 << 20,
			RDP: contract.RDPLimits{
				MaxPendingTasks: 8,
				MaxTaskHistory:  16,
				ConnectTimeout:  100 * time.Millisecond,
				ToolTimeout:     time.Second,
				ToolTimeoutMax:  5 * time.Second,
				ShellTimeout:    2 * time.Second,
				ShellTimeoutMax: 5 * time.Second,
			},
		},
	}, Dependencies{Authorizer: policy, Credentials: credentials})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("closing the service: %v", err)
		}
	})

	alice := callFor(ownerOf("alice"))
	connect, err := svc.Connect(context.Background(), alice, "remote-1")
	if err != nil {
		t.Fatalf("policy-authorised connect: %v", err)
	}
	if !validOpaqueID(string(connect.Binding.TargetRef)) {
		t.Fatalf("remote target_ref %q is not a server-issued handle", connect.Binding.TargetRef)
	}
	if string(connect.Binding.TargetRef) == string(connect.Binding.ConnectionID) {
		t.Fatalf("remote target_ref %q reused the connection id", connect.Binding.TargetRef)
	}
	svc.mu.Lock()
	remoteSnapshot := svc.byConnection[connect.ID].binding
	svc.mu.Unlock()
	if remoteSnapshot.TargetRef != connect.Binding.TargetRef || remoteSnapshot.Target.Ref != remoteSnapshot.TargetRef {
		t.Fatalf("remote binding snapshot %+v disagrees with published ref %q", remoteSnapshot, connect.Binding.TargetRef)
	}

	local := callFor(ownerOf("local"))
	open, err := svc.OpenLocalTarget(context.Background(), local, "local-1")
	if err != nil {
		t.Fatalf("policy-authorised local open: %v", err)
	}
	if !validOpaqueID(string(open.Binding.TargetRef)) {
		t.Fatalf("local target_ref %q is not a server-issued handle", open.Binding.TargetRef)
	}
	if string(open.Binding.TargetRef) == string(open.Binding.LocalTargetRef) {
		t.Fatalf("local target_ref %q reused the local endpoint handle", open.Binding.TargetRef)
	}
	// The policy's Check re-equates the snapshot with the configured profile, so
	// the installed handle must not make a legal invocation fail.
	if _, err := svc.Invoke(context.Background(), local, toolargs.RDPRequest{
		Name:      "rdp_wait",
		Endpoint:  contract.Endpoint{LocalTargetRef: open.Ref},
		Arguments: waitArgs(0.001),
	}); err != nil {
		t.Fatalf("policy check on the accepted local binding: %v", err)
	}
}
