package ssh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// execPTY builds one PTY execution option set.
func execPTY(cols, rows int32) toolargs.ExecuteOptions {
	return toolargs.ExecuteOptions{EnablePTY: true, PTYCols: cols, PTYRows: rows}
}

// TestPersistentShellStateAndExactBytes proves that consecutive jobs share one
// long-lived shell and that payload bytes survive without trimming, newline
// injection or decoding.
func TestPersistentShellStateAndExactBytes(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()

	steps := []struct {
		command string
		stdout  string
		stderr  string
		code    int32
	}{
		{command: "cd /var/tmp", stdout: ""},
		{command: "pwd", stdout: "/var/tmp\n"},
		{command: "export FOO=bar", stdout: ""},
		{command: "echo $FOO", stdout: "bar\n"},
		{command: "emit-out 0001020300ff", stdout: "\x00\x01\x02\x03\x00\xff"},
		{command: "emit-out 616263", stdout: "abc"},
		{command: "emit-both 6f7574 657272", stdout: "out", stderr: "err"},
		{command: "emit-err 626164 7", stderr: "bad", code: 7},
	}
	for _, step := range steps {
		job := f.execute(step.command, toolargs.ExecuteOptions{})
		done := f.waitTerminal(job.ID)
		wantState := contract.State("completed")
		if step.code != 0 {
			wantState = "failed"
		}
		if done.State != wantState {
			t.Fatalf("%q state = %q fault=%+v", step.command, done.State, done.Fault)
		}
		if step.code != 0 && (done.ExitCode == nil || *done.ExitCode != step.code) {
			t.Fatalf("%q exit code = %v, want %d", step.command, done.ExitCode, step.code)
		}
		writer := f.outs.lastWriter()
		if got := string(writer.block(0)); got != step.stdout {
			t.Fatalf("%q stdout = %q, want %q", step.command, got, step.stdout)
		}
		if got := string(writer.block(1)); got != step.stderr {
			t.Fatalf("%q stderr = %q, want %q", step.command, got, step.stderr)
		}
	}
	stats := f.server.stats()
	if stats.Sessions != 1 || stats.ShellStarts != 1 || stats.Connections != 1 {
		t.Fatalf("expected one persistent shell, got %+v", stats)
	}
}

// TestShellStateSurvivesLoginWrapper proves the login wrapper is a real child
// shell invocation and that quoting is preserved exactly.
func TestShellStateSurvivesLoginWrapper(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	for _, command := range []string{"echo 'quoted value'", "emit-out 00ff", "echo done"} {
		job := f.execute(command, toolargs.ExecuteOptions{UseLoginShell: true})
		done := f.waitTerminal(job.ID)
		if done.State != "completed" {
			t.Fatalf("login %q state = %q fault=%+v", command, done.State, done.Fault)
		}
		stats := f.server.stats()
		if !stats.LastLogin {
			t.Fatalf("server did not observe the login wrapper for %q", command)
		}
		if stats.LastBody != command {
			t.Fatalf("wrapped body = %q, want %q", stats.LastBody, command)
		}
	}
	if got := string(f.outs.lastWriter().block(0)); got != "done\n" {
		t.Fatalf("last stdout = %q", got)
	}
}

// TestPTYVariantsAndParallelConnections covers absent, defaulted, zero and
// positive PTY dimensions plus two concurrently live shells.
func TestPTYVariantsAndParallelConnections(t *testing.T) {
	f := newFixture(t, nil)

	plain := f.connect()
	job := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(job.ID)
	if got := f.server.stats().PTY; len(got) != 0 {
		t.Fatalf("plain connection requested PTY: %+v", got)
	}

	defaulted := f.connect()
	job = f.execute("pwd", execPTY(0, 0))
	f.waitTerminal(job.ID)
	if got := f.server.stats().PTY; len(got) != 1 || got[0].Cols != 80 || got[0].Rows != 24 {
		t.Fatalf("default PTY dims = %+v, want 80x24", got)
	}

	positive := f.connect()
	job = f.execute("pwd", execPTY(120, 40))
	f.waitTerminal(job.ID)
	if got := f.server.stats().PTY; len(got) != 2 || got[1].Cols != 120 || got[1].Rows != 40 {
		t.Fatalf("positive PTY dims = %+v, want 120x40", got)
	}

	// A later command never resizes or recreates the shell's first PTY.
	job = f.execute("pwd", execPTY(200, 50))
	f.waitTerminal(job.ID)
	if got := f.server.stats().PTY; len(got) != 2 || got[1].Cols != 120 || got[1].Rows != 40 {
		t.Fatalf("PTY re-requested for a later command: %+v", got)
	}

	// Two connections execute at the same time with independent shells.
	var wg sync.WaitGroup
	runOn := func(connection contract.ConnectionID, command string) {
		defer wg.Done()
		value := command
		info, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{ConnectionID: connection, Command: &value})
		if err != nil {
			t.Errorf("Execute on %s: %v", connection, err)
			return
		}
		f.waitTerminal(info.ID)
	}
	wg.Add(2)
	go runOn(plain.ID, "tag parallel-a")
	go runOn(defaulted.ID, "tag parallel-b")
	wg.Wait()
	stats := f.server.stats()
	if stats.Sessions != 3 || stats.ShellStarts != 3 {
		t.Fatalf("parallel sessions = %+v, want three persistent shells", stats)
	}
	seen := map[string]bool{}
	for _, command := range stats.Commands {
		seen[command] = true
	}
	if !seen["parallel-a"] || !seen["parallel-b"] {
		t.Fatalf("parallel commands = %v", stats.Commands)
	}
	_ = positive
}

// TestNoTruncationLargeOutput proves exact-byte delivery of one megabyte with
// no line or byte limits applied on the way to the consumer writer.
func TestNoTruncationLargeOutput(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	const size = 1 << 20
	job := f.execute("emit-big "+strconv.Itoa(size), toolargs.ExecuteOptions{})
	done := f.waitTerminal(job.ID)
	if done.State != "completed" {
		t.Fatalf("state = %q fault=%+v", done.State, done.Fault)
	}
	got := f.outs.lastWriter().block(0)
	if len(got) != size {
		t.Fatalf("stdout bytes = %d, want %d", len(got), size)
	}
	if !bytes.Equal(got, patternBytes(size)) {
		t.Fatal("large stdout was truncated, reordered or padded")
	}
}

// TestHugeCommandUploadStreamsThroughReader proves that a command larger than
// any single read buffer is streamed exactly, claimed once and released.
func TestHugeCommandUploadStreamsThroughReader(t *testing.T) {
	f := newFixture(t, nil)
	connection := f.connect()
	payload := "body-len\n" + strings.Repeat("x", 1<<20)
	digest := sha256.Sum256([]byte(payload))
	begin, err := f.mgr.BeginCommandUpload(context.Background(), f.call(), connection.ID, int64(len(payload)), digest)
	if err != nil {
		t.Fatalf("BeginCommandUpload: %v", err)
	}
	for offset := 0; offset < len(payload); {
		end := offset + 64<<10
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := f.mgr.CommandUploadChunk(context.Background(), f.call(), contract.UploadChunk{ID: begin.ID, Offset: int64(offset), Data: []byte(payload[offset:end])}); err != nil {
			t.Fatalf("CommandUploadChunk(%d): %v", offset, err)
		}
		offset = end
	}
	if _, err := f.mgr.CommitCommandUpload(context.Background(), f.call(), begin.ID); err != nil {
		t.Fatalf("CommitCommandUpload: %v", err)
	}
	uploadID := begin.ID
	job, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{ConnectionID: connection.ID, UploadID: &uploadID})
	if err != nil {
		t.Fatalf("Execute upload: %v", err)
	}
	done := f.waitTerminal(job.ID)
	if done.State != "completed" {
		t.Fatalf("upload job state = %q fault=%+v", done.State, done.Fault)
	}
	want := strconv.Itoa(len(payload)) + "\n"
	if got := string(f.outs.lastWriter().block(0)); got != want {
		t.Fatalf("observed body length = %q, want %q", got, want)
	}
	if staged := len(f.ins.stagedCommand()); staged != 0 {
		t.Fatalf("upload path staged a direct command of %d bytes", staged)
	}
	if _, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{ConnectionID: connection.ID, UploadID: &uploadID}); err == nil {
		t.Fatal("one upload was claimed twice")
	}
}

// TestMarkerInjectionIsRejectedAndShellRecovers proves a forged completion
// marker can never be emitted and that the next job gets a fresh shell.
func TestMarkerInjectionIsRejectedAndShellRecovers(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	job, err := f.executeErr("echo "+markerPrefix+"deadbeef__", toolargs.ExecuteOptions{})
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	done := f.waitTerminal(job.ID)
	if done.State != "failed" {
		t.Fatalf("injection state = %q", done.State)
	}
	fault := done.Fault
	if fault == nil || fault.Code != "invalid_argument" || fault.Field != "command" {
		t.Fatalf("injection fault = %+v", fault)
	}
	next := f.execute("pwd", toolargs.ExecuteOptions{})
	completed := f.waitTerminal(next.ID)
	if completed.State != "completed" {
		t.Fatalf("post-injection job state = %q fault=%+v", completed.State, completed.Fault)
	}
	stats := f.server.stats()
	for _, command := range stats.Commands {
		if strings.Contains(command, "deadbeef") {
			t.Fatalf("injected command reached the shell: %q", command)
		}
	}
	if stats.ShellStarts != 2 {
		t.Fatalf("shell starts = %d, want 2 after a rejected command", stats.ShellStarts)
	}
}

// TestExitCodesAndSignals maps the remote status onto JobInfo exit/signal
// fields without inventing a success state.
func TestExitCodesAndSignals(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	cases := []struct {
		command string
		code    int32
		signal  int32
	}{
		{command: "exit 3", code: 3},
		{command: "exit 137", code: 137, signal: 9},
	}
	for _, testCase := range cases {
		job := f.execute(testCase.command, toolargs.ExecuteOptions{})
		done := f.waitTerminal(job.ID)
		if done.State != "failed" {
			t.Fatalf("%q state = %q", testCase.command, done.State)
		}
		if done.ExitCode == nil || *done.ExitCode != testCase.code {
			t.Fatalf("%q exit = %v, want %d", testCase.command, done.ExitCode, testCase.code)
		}
		if testCase.signal == 0 {
			if done.Signal != nil {
				t.Fatalf("%q signal = %v, want nil", testCase.command, done.Signal)
			}
			continue
		}
		if done.Signal == nil || *done.Signal != testCase.signal {
			t.Fatalf("%q signal = %v, want %d", testCase.command, done.Signal, testCase.signal)
		}
	}
}

// TestManagerOwnedContextSurvivesLaunchContext proves the returned job is
// application-owned: cancelling the request context after admission cannot
// abort the remote command.
func TestManagerOwnedContextSurvivesLaunchContext(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	ctx, cancel := context.WithCancel(context.Background())
	value := "sleep-emit 120 6f6b"
	job, err := f.mgr.Execute(ctx, f.call(), toolargs.SSHExecute{ConnectionID: f.conn.ID, Command: &value})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	cancel()
	done := f.waitTerminal(job.ID)
	if done.State != "completed" {
		t.Fatalf("job after launch-context cancel = %q fault=%+v", done.State, done.Fault)
	}
	if got := string(f.outs.lastWriter().block(0)); got != "ok" {
		t.Fatalf("stdout = %q", got)
	}
}

// TestConnectionAndQueueAdmissionCaps proves counted admission fails with a
// typed queue_full fault instead of overcommitting resources.
func TestConnectionAndQueueAdmissionCaps(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.limits.SSH.MaxConnections = 1
		f.limits.SSH.MaxJobsPerConnection = 2
		f.limits.SSH.MaxQueuedPerConnection = 1
	})
	f.connect()
	_, err := f.connectErr()
	expectFault(t, err, "queue_full")
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	queued := f.execute("tag queued", toolargs.ExecuteOptions{})
	_, err = f.executeErr("tag rejected", toolargs.ExecuteOptions{})
	expectFault(t, err, "queue_full")
	receipt, err := f.mgr.CancelJob(context.Background(), f.call(), queued.ID)
	if err != nil || receipt.State != "cancelled" {
		t.Fatalf("cancel queued = %+v, %v", receipt, err)
	}
	f.mgr.mu.Lock()
	remaining := len(f.mgr.conns[f.conn.ID].queue)
	f.mgr.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("queue length = %d after cancel, want 0", remaining)
	}
}

// TestQueuedJobWaitDeadlineAndGlobalJobEviction covers the bounded queue wait
// and the oldest-terminal metadata eviction policy.
func TestQueuedJobWaitDeadlineAndGlobalJobEviction(t *testing.T) {
	f := newFixture(t, func(f *fixture) {
		f.limits.SSH.MaxJobs = 3
		f.limits.Timeouts.QueueWait = 80 * time.Millisecond
	})
	f.connect()
	running := f.execute("sleep 400", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 400")
	waiting := f.execute("tag waiting", toolargs.ExecuteOptions{})
	expired := f.waitTestJob(waiting.ID)
	if expired.State != "failed" || expired.Fault == nil || expired.Fault.Code != "deadline_exceeded" {
		t.Fatalf("queued job = %+v, want failed deadline_exceeded", expired)
	}
	f.waitTerminal(running.ID)

	// Fill the global metadata budget; the oldest terminal record is evicted
	// instead of failing the new admission.
	first := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(first.ID)
	second := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(second.ID)
	third := f.execute("pwd", toolargs.ExecuteOptions{})
	f.waitTerminal(third.ID)
	fourth := f.execute("pwd", toolargs.ExecuteOptions{})
	if done := f.waitTerminal(fourth.ID); done.State != "completed" {
		t.Fatalf("fourth job = %+v", done)
	}
	if _, err := f.mgr.JobStatus(context.Background(), f.owner, first.ID); err == nil {
		t.Fatal("oldest terminal job metadata was not evicted")
	}
	f.mgr.mu.Lock()
	count := len(f.mgr.jobs)
	f.mgr.mu.Unlock()
	if count != 3 {
		t.Fatalf("global job records = %d, want the bounded 3", count)
	}
}

// waitTestJob waits for a terminal state without using a shared t.Fatalf that
// could hide the exact record under test.
func (f *fixture) waitTestJob(id contract.JobID) contract.JobInfo {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		info := f.job(id)
		if terminalState(info.State) {
			return info
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("job %s never terminated; last = %+v", id, info)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// TestCancelRunningJobResetsShellAndBlocksFollowers proves cancellation stops
// the remote command, reports state loss and parks followers until Resume.
func TestCancelRunningJobResetsShellAndBlocksFollowers(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	follower := f.execute("tag follower", toolargs.ExecuteOptions{})
	f.waitJob(follower.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	receipt, err := f.mgr.CancelJob(context.Background(), f.call(), running.ID)
	if err != nil {
		t.Fatalf("CancelJob: %v", err)
	}
	if receipt.State != "cancelled" || !receipt.StateLost {
		t.Fatalf("cancel receipt = %+v", receipt)
	}
	parked := f.job(follower.ID)
	if parked.State != "queued" || parked.BlockedReason != "shell_reset" || !parked.StateLost {
		t.Fatalf("follower after cancel = %+v", parked)
	}
	if commands := f.server.stats().Commands; len(commands) != 0 {
		t.Fatalf("follower dispatched without resume: %v", commands)
	}
	if _, err := f.mgr.Resume(context.Background(), f.call(), f.conn.ID, []contract.JobID{follower.ID}); err != nil {
		t.Fatalf("Resume follower: %v", err)
	}
	if done := f.waitTerminal(follower.ID); done.State != "completed" {
		t.Fatalf("resumed follower = %+v", done)
	}
	if got := string(f.outs.lastWriter().block(0)); got != "follower\n" {
		t.Fatalf("follower stdout = %q", got)
	}
}

// TestCloseJoinsWorkersAndInterruptsUncertainWork proves bounded shutdown:
// running effects become interrupted/outcome_unknown and queued work is
// cancelled, with all worker goroutines joined before Close returns.
func TestCloseJoinsWorkersAndInterruptsUncertainWork(t *testing.T) {
	f := newFixture(t, nil)
	f.connect()
	running := f.execute("sleep 5000", toolargs.ExecuteOptions{})
	f.waitJob(running.ID, func(info contract.JobInfo) bool { return info.State == "running" })
	f.waitDispatched("sleep 5000")
	queued := f.execute("tag queued", toolargs.ExecuteOptions{})
	f.waitJob(queued.ID, func(info contract.JobInfo) bool { return info.State == "queued" })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.mgr.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if state := f.mgr.jobs[running.ID].state; state != "interrupted" {
		t.Fatalf("running job after shutdown = %q", state)
	}
	if state := f.mgr.jobs[queued.ID].state; state != "cancelled" {
		t.Fatalf("queued job after shutdown = %q", state)
	}
	if fault := f.mgr.jobs[running.ID].fault; fault == nil || fault.Code != "outcome_unknown" {
		t.Fatalf("running fault = %+v", fault)
	}
	if err := f.mgr.Close(ctx); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	value := "pwd"
	if _, err := f.mgr.Execute(context.Background(), f.call(), toolargs.SSHExecute{ConnectionID: f.conn.ID, Command: &value}); err == nil {
		t.Fatal("Execute after Close unexpectedly succeeded")
	}
}
