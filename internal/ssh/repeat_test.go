package ssh

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// settle closes one fixture deterministically: manager workers first, then the
// fixture lifetime context and the remote transports.
func (f *fixture) settle() {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := f.mgr.Close(ctx); err != nil {
		cancel()
		f.t.Fatalf("Close: %v", err)
	}
	cancel()
	f.lifeCancel()
	f.server.dropConnections()
}

// TestLifecycleRepetitionLeaksNoGoroutines proves twenty full create/execute/
// close cycles return the process to its goroutine baseline: every pump,
// reader and worker is joined, not orphaned.
func TestLifecycleRepetitionLeaksNoGoroutines(t *testing.T) {
	base := runtime.NumGoroutine()
	for round := 0; round < 20; round++ {
		f := newFixture(t, nil)
		connection := f.connect()
		job := f.execute("pwd", toolargs.ExecuteOptions{})
		if done := f.waitTerminal(job.ID); done.State != "completed" {
			t.Fatalf("round %d job = %+v", round, done)
		}
		if got := string(f.outs.lastWriter().block(0)); got != "/home/fixture\n" {
			t.Fatalf("round %d stdout = %q", round, got)
		}
		if stats := f.server.stats(); stats.Sessions != 1 {
			t.Fatalf("round %d sessions = %+v", round, stats)
		}
		f.settle()
		if round == 0 {
			_ = connection
		}
	}
	waitFor(t, 5*time.Second, "goroutines to settle after lifecycle repetition", func() bool {
		return runtime.NumGoroutine() <= base+8
	})
}

// TestShellResetRepetitionRecoversEveryRound proves repeated cancellation →
// shell reset → follower blocking → explicit resume converges to one live
// shell each round, with state loss reported but no lost or replayed job.
func TestShellResetRepetitionRecoversEveryRound(t *testing.T) {
	for round := 0; round < 10; round++ {
		f := newFixture(t, nil)
		f.connect()
		running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
		f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
		f.waitDispatched("sleep 5000")
		f.waitDispatched("sleep 5000")
		follower := f.execute("tag follower", toolargs.ExecuteOptions{})
		f.waitJob(follower.ID, func(info contract.JobInfo) bool { return info.State == "queued" })

		receipt, err := f.mgr.CancelJob(context.Background(), f.call(), running.ID)
		if err != nil {
			t.Fatalf("round %d CancelJob: %v", round, err)
		}
		if receipt.State != "cancelled" || !receipt.StateLost {
			t.Fatalf("round %d cancel receipt = %+v", round, receipt)
		}
		parked := f.job(follower.ID)
		if parked.State != "queued" || parked.BlockedReason != "shell_reset" || !parked.StateLost {
			t.Fatalf("round %d follower after reset: id=%s state=%q blocked=%q lost=%v started=%v", round, follower.ID, parked.State, parked.BlockedReason, parked.StateLost, parked.StartedAt)
		}
		if _, err := f.mgr.Resume(context.Background(), f.call(), f.conn.ID, []contract.JobID{follower.ID}); err != nil {
			t.Fatalf("round %d Resume: %v", round, err)
		}
		done := f.waitTerminal(follower.ID)
		if done.State != "completed" {
			t.Fatalf("round %d resumed follower state=%q fault=%+v", round, done.State, done.Fault)
		}
		// StateLost is retained as history: this job did run after the shell
		// state was discarded, and the record never pretends otherwise.
		if !done.StateLost {
			t.Fatalf("round %d resumed follower dropped its state-loss history", round)
		}
		if got := string(f.outs.lastWriter().block(0)); got != "follower\n" {
			t.Fatalf("round %d follower stdout = %q", round, got)
		}
		stats := f.server.stats()
		if stats.ShellStarts != 2 {
			t.Fatalf("round %d shell starts = %d, want one reset + one fresh shell", round, stats.ShellStarts)
		}
		if len(stats.Commands) != 1 || stats.Commands[0] != "follower" {
			t.Fatalf("round %d dispatched commands = %v, want only the resumed follower", round, stats.Commands)
		}
		f.settle()
	}
}

// TestDisconnectResumeRepetitionIsStable proves repeated transport loss,
// establishment-only recovery and ordered resume keep exact IDs and dispatch
// order across rounds, without replaying the uncertain effect.
func TestDisconnectResumeRepetitionIsStable(t *testing.T) {
	for round := 0; round < 8; round++ {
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
			t.Fatalf("round %d interrupted = %+v", round, interrupted)
		}
		f.waitConnection(connection.ID, func(info contract.ConnectionInfo) bool {
			return info.State == "blocked" && info.BlockedReason == "awaiting_resume" && info.StateLost
		})
		started := f.server.stats().ShellStarts
		if _, err := f.mgr.Reconnect(context.Background(), f.call(), connection.ID); err != nil {
			t.Fatalf("round %d Reconnect: %v", round, err)
		}
		if stats := f.server.stats(); stats.ShellStarts != started || len(stats.Commands) != 0 {
			t.Fatalf("round %d recovery dispatched work: %+v", round, stats)
		}
		if _, err := f.mgr.Resume(context.Background(), f.call(), connection.ID, []contract.JobID{second.ID, first.ID}); err != nil {
			t.Fatalf("round %d Resume: %v", round, err)
		}
		for _, id := range []contract.JobID{second.ID, first.ID} {
			if done := f.waitTerminal(id); done.State != "completed" {
				t.Fatalf("round %d resumed job %s = %+v", round, id, done)
			}
		}
		commands := f.server.stats().Commands
		if len(commands) != 2 || commands[0] != "second" || commands[1] != "first" {
			t.Fatalf("round %d dispatch order = %v", round, commands)
		}
		f.settle()
	}
}
