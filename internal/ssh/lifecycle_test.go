package ssh

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// loseTransport closes the remote side of the live connection, which is what an
// unplanned transport loss looks like to the manager.
func (f *fixture) loseTransport() {
	f.t.Helper()
	f.server.dropConnections()
}

// TestConnectionLossRetainsJobsAndResumesInExactOrder proves the core recovery
// contract: the active effect is uncertain, retained jobs stay queued, recovery
// never dispatches, and an explicit ordered resume reuses the same IDs.
func TestConnectionLossRetainsJobsAndResumesInExactOrder(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	first := f.execute("tag first", toolargs.ExecuteOptions{})
	second := f.execute("tag second", toolargs.ExecuteOptions{})
	for _, id := range []contract.JobID{first.ID, second.ID} {
		f.waitJob(id, func(info contract.JobInfo) bool { return info.State == "queued" })
	}
	f.loseTransport()

	interrupted := f.waitTerminal(running.ID)
	if interrupted.State != "interrupted" || interrupted.Fault == nil || interrupted.Fault.Code != "outcome_unknown" {
		t.Fatalf("lost running job = %+v", interrupted)
	}
	blocked := f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})
	if !blocked.StateLost {
		t.Fatalf("blocked connection did not report state loss: %+v", blocked)
	}
	shellStarts := f.server.stats().ShellStarts
	for _, id := range []contract.JobID{first.ID, second.ID} {
		info := f.job(id)
		if info.State != "queued" || info.BlockedReason != "connection_lost" || !info.StateLost {
			t.Fatalf("retained job %s = %+v", id, info)
		}
	}
	if commands := f.server.stats().Commands; len(commands) != 0 {
		t.Fatalf("recovery dispatched retained jobs: %v", commands)
	}

	reconnected, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if reconnected.State != "blocked" || reconnected.BlockedReason != "awaiting_resume" {
		t.Fatalf("reconnect state = %+v", reconnected)
	}
	if stats := f.server.stats(); stats.ShellStarts != shellStarts || len(stats.Commands) != 0 {
		t.Fatalf("reconnect dispatched work: %+v", stats)
	}

	receipt, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{second.ID, first.ID})
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if receipt.State != "queued" || len(receipt.JobIDs) != 2 || receipt.JobIDs[0] != second.ID || receipt.JobIDs[1] != first.ID {
		t.Fatalf("resume receipt = %+v", receipt)
	}
	for _, id := range []contract.JobID{second.ID, first.ID} {
		if done := f.waitTerminal(id); done.State != "completed" {
			t.Fatalf("resumed job %s = %+v", id, done)
		}
	}
	commands := f.server.stats().Commands
	if len(commands) != 2 || commands[0] != "second" || commands[1] != "first" {
		t.Fatalf("dispatch order = %v, want the requested order", commands)
	}
}

// TestRecoveryExhaustionIsVisibleAndEstablishmentOnly proves retry exhaustion
// is a connection observation, retries only touch establishment and no retained
// job is ever dispatched without Resume.
func TestRecoveryExhaustionIsVisibleAndEstablishmentOnly(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.limits.SSH.Retry = contract.RetryPolicy{Retries: 2, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond}
	})
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	follower := f.execute("tag follower", toolargs.ExecuteOptions{})
	f.waitJob(follower.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.dialer.setErrors(errors.New("dial failed"), errors.New("dial failed"), errors.New("dial failed"))
	f.loseTransport()
	f.waitTerminal(running.ID)
	exhausted := f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool { return info.RetryExhausted })
	if exhausted.State != "blocked" || exhausted.BlockedReason != "connection_lost" {
		t.Fatalf("exhausted connection = %+v", exhausted)
	}
	if got := f.dialer.callCount(); got != 4 {
		t.Fatalf("establishment dials = %d, want 1 connect + retries+1 recovery", got)
	}
	acquired, closed := f.creds.counts()
	if acquired != 2 || closed != 2 {
		// One lease for the initial connect, one for the recovery campaign.
		t.Fatalf("credential leases acquired=%d closed=%d, want 2/2", acquired, closed)
	}
	if info := f.job(follower.ID); info.State != "queued" || info.BlockedReason != "connection_lost" {
		t.Fatalf("follower after exhaustion = %+v", info)
	}
	if _, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{follower.ID}); err == nil {
		t.Fatal("Resume without a live transport unexpectedly succeeded")
	}
	if commands := f.server.stats().Commands; len(commands) != 0 {
		t.Fatalf("exhausted recovery dispatched work: %v", commands)
	}

	reconnected, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID)
	if err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	if reconnected.RetryExhausted || reconnected.State != "blocked" || reconnected.BlockedReason != "awaiting_resume" {
		t.Fatalf("recovered connection = %+v", reconnected)
	}
	if _, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{follower.ID}); err != nil {
		t.Fatalf("Resume after reconnect: %v", err)
	}
	if done := f.waitTerminal(follower.ID); done.State != "completed" {
		t.Fatalf("resumed follower = %+v", done)
	}
}

// TestConnectionLossWithoutFollowersRecoversEligible proves a connection with
// no retained work becomes live again after recovery while still reporting the
// shell state it lost.
func TestConnectionLossWithoutFollowersRecoversEligible(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	f.loseTransport()
	f.waitTerminal(running.ID)
	recovered := f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "running" && !info.RetryExhausted
	})
	if !recovered.StateLost {
		t.Fatalf("recovered connection lost state reporting: %+v", recovered)
	}
	job := f.execute("pwd", toolargs.ExecuteOptions{})
	if done := f.waitTerminal(job.ID); done.State != "completed" {
		t.Fatalf("post-recovery job = %+v", done)
	}
}

// TestTrueCloseRetainsBlockedIDs proves CloseConnection is a terminal handle
// but never silently drops the retained queued IDs.
func TestTrueCloseRetainsBlockedIDs(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	retained := f.execute("tag retained", toolargs.ExecuteOptions{})
	f.waitJob(retained.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool { return info.State == "blocked" })
	closed, err := f.mgr.CloseConnection(context.Background(), f.call(), connection.ID)
	if err != nil {
		t.Fatalf("CloseConnection: %v", err)
	}
	if closed.State != "completed" || closed.BlockedReason != "connection_closed" {
		t.Fatalf("closed connection = %+v", closed)
	}
	if info := f.job(retained.ID); info.State != "queued" {
		t.Fatalf("retained job after true close = %+v", info)
	}
	page, err := f.mgr.Jobs(context.Background(), f.owner, connection.ID, contract.ListQuery{})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("jobs after true close = %+v, %v", page, err)
	}
	_, err = f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{retained.ID})
	expectFault(t, err, "not_found")
}

// TestUncertainEffectIsNeverReplayable proves an interrupted running job is a
// terminal record that Resume refuses to recreate.
func TestUncertainEffectIsNeverReplayable(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	f.loseTransport()
	interrupted := f.waitTerminal(running.ID)
	if interrupted.State != "interrupted" || interrupted.Fault == nil || interrupted.Fault.Code != "outcome_unknown" {
		t.Fatalf("interrupted job = %+v", interrupted)
	}
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return (info.State == "blocked" && info.BlockedReason == "awaiting_resume") || info.State == "running"
	})
	if _, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	_, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{running.ID})
	expectFault(t, err, "invalid_argument")
}

// TestResumeValidationIsAllOrNone proves an invalid list moves nothing, and a
// duplicate, foreign or already-dispatched ID rejects the whole request.
func TestResumeValidationIsAllOrNone(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	first := f.execute("tag first", toolargs.ExecuteOptions{})
	second := f.execute("tag second", toolargs.ExecuteOptions{})
	for _, id := range []contract.JobID{first.ID, second.ID} {
		f.waitJob(id, func(info contract.JobInfo) bool { return info.State == "queued" })
	}
	// A non-empty eligible queue is not resumable: all-or-none rejection.
	_, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{first.ID})
	expectFault(t, err, "invalid_argument")

	f.loseTransport()
	f.waitTerminal(running.ID)
	f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
		return info.State == "blocked" && info.BlockedReason == "awaiting_resume"
	})
	if _, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID); err != nil {
		t.Fatalf("Reconnect: %v", err)
	}
	unknown := contract.JobID("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	cases := [][]contract.JobID{
		{first.ID, first.ID},
		{first.ID, unknown},
		{unknown},
	}
	for _, list := range cases {
		_, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, list)
		expectFault(t, err, "invalid_argument")
	}
	for _, id := range []contract.JobID{first.ID, second.ID} {
		if info := f.job(id); info.State != "queued" || info.BlockedReason != "connection_lost" {
			t.Fatalf("job %s moved by an invalid resume: %+v", id, info)
		}
	}
	if commands := f.server.stats().Commands; len(commands) != 0 {
		t.Fatalf("invalid resume dispatched work: %v", commands)
	}
}

// TestConnectEstablishmentRetriesAreBounded proves the initial connect retries
// only transport establishment, then reports one typed exhaustion and leaves no
// visible connection.
func TestConnectEstablishmentRetriesAreBounded(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.limits.SSH.Retry = contract.RetryPolicy{Retries: 2, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond}
	})
	f.dialer.setErrors(errors.New("dial failed"), errors.New("dial failed"), errors.New("dial failed"))
	_, err := f.connectErr()
	expectFault(t, err, "connection_lost")
	if got := f.dialer.callCount(); got != 3 {
		t.Fatalf("dial attempts = %d, want 3", got)
	}
	if got := f.resolver.calls(); got != 1 {
		t.Fatalf("resolves = %d, want exactly one", got)
	}
	acquired, closed := f.creds.counts()
	if acquired != 1 || closed != 1 {
		t.Fatalf("credential lease acquired=%d closed=%d, want 1/1", acquired, closed)
	}
	page, err := f.mgr.Connections(context.Background(), f.owner, contract.ListQuery{})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("connections after failed connect = %+v, %v", page, err)
	}
}

// TestRevokeWakesAndJoinsRunningWork covers principal revocation as a shutdown
// path: the shell stops, the running job is interrupted and queued work is
// cancelled without leaving a worker behind.
func TestRevokeWakesAndJoinsRunningWork(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	queued := f.execute("tag queued", toolargs.ExecuteOptions{})
	f.waitJob(queued.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	if err := f.mgr.Revoke(context.Background(), f.owner.Principal); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	f.mgr.mu.Lock()
	runningState := f.mgr.jobs[running.ID].state
	queuedState := f.mgr.jobs[queued.ID].state
	f.mgr.mu.Unlock()
	if runningState != "interrupted" {
		t.Fatalf("running job after revoke = %q", runningState)
	}
	if queuedState != "cancelled" {
		t.Fatalf("queued job after revoke = %q", queuedState)
	}
	if err := f.mgr.Revoke(context.Background(), ""); err == nil {
		t.Fatal("empty principal accepted")
	}
}
