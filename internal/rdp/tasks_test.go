package rdp

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

func newTestManager(t *testing.T) *taskManager {
	t.Helper()
	var seq atomic.Int64
	return newTaskManager(contract.Limits{RDP: contract.RDPLimits{
		MaxPendingTasks: 4,
		MaxTaskHistory:  4,
	}}, contract.Binding{
		Owner: contract.Owner{Principal: "alice", ServerGeneration: "gen-1"},
	}, nil, func() (string, error) {
		return fmt.Sprintf("%032x", seq.Add(1)), nil
	}, time.Now)
}

// A task published before the agent attaches must expose the generation as soon
// as the attach is recorded, while it is still running and through every read
// path (list, get, cancel).
func TestAgentGenerationBackfillsARunningTask(t *testing.T) {
	m := newTestManager(t)
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = m.run(context.Background(), "rdp_wait", "Wait", time.Minute, nil, func(context.Context) (toolResult, error) {
			close(started)
			<-release
			return textResult("done"), nil
		})
	}()
	<-started

	before := m.list("alice")
	if len(before) != 1 || before[0].Binding.AgentGeneration != "" {
		t.Fatalf("pre-attach task = %+v", before)
	}
	m.setAgentGeneration("build-2")

	after := m.list("alice")
	if len(after) != 1 || after[0].Binding.AgentGeneration != "build-2" {
		t.Fatalf("running task after attach = %+v", after)
	}
	if got, ok := m.get("alice", after[0].ID); !ok || got.Binding.AgentGeneration != "build-2" {
		t.Fatalf("get after attach = %+v, %v", got, ok)
	}
	cancelled, err := m.cancelTask(allowEffect, "alice", after[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled.Binding.AgentGeneration != "build-2" {
		t.Fatalf("cancel projection = %+v", cancelled)
	}
	close(release)
	<-done
}

// A task that finished while the attach was still in flight must not keep an
// empty generation forever when the attach lands afterwards.
func TestAgentGenerationBackfillsAFinishedTask(t *testing.T) {
	m := newTestManager(t)
	_, task, err := m.run(context.Background(), "rdp_wait", "Wait", time.Minute, nil, func(context.Context) (toolResult, error) {
		return textResult("ok"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if task.Binding.AgentGeneration != "" {
		t.Fatalf("finished before attach = %+v", task)
	}
	m.setAgentGeneration("build-3")
	after := m.list("alice")
	if len(after) != 1 || after[0].Binding.AgentGeneration != "build-3" {
		t.Fatalf("finished task after late attach = %+v", after)
	}
}

// The endpoint identity is two fields that setAgentGeneration replaces together
// under the manager lock. run must copy both in the critical section that
// publishes the task; copying them before the lock publishes a task whose
// private binding and public projection disagree. Under -race the pre-fix copy
// is reported as an unsynchronized read, and the final scan checks that every
// retained task carries one coherent pair.
func TestAgentGenerationConcurrentRunKeepsBindingPair(t *testing.T) {
	var seq atomic.Int64
	m := newTaskManager(contract.Limits{RDP: contract.RDPLimits{
		MaxPendingTasks: 64,
		MaxTaskHistory:  64,
	}}, contract.Binding{
		Owner:           contract.Owner{Principal: "alice", ServerGeneration: "gen-1"},
		AgentGeneration: "gen-a",
	}, nil, func() (string, error) {
		return fmt.Sprintf("%032x", seq.Add(1)), nil
	}, time.Now)

	const (
		workers   = 8
		perWorker = 200
	)
	start := make(chan struct{})
	var workerWG sync.WaitGroup
	workerWG.Add(workers)
	for range workers {
		go func() {
			defer workerWG.Done()
			<-start
			for range perWorker {
				_, task, err := m.run(context.Background(), "rdp_get_system_info", "GetSystemInfo", time.Minute, nil, func(context.Context) (toolResult, error) {
					return textResult("ok"), nil
				})
				if err != nil {
					t.Errorf("run: %v", err)
					return
				}
				switch got := task.Binding.AgentGeneration; got {
				case "gen-a", "gen-b":
				default:
					t.Errorf("task %s exposed generation %q", task.ID, got)
				}
			}
		}()
	}

	stop := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		<-start
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				m.setAgentGeneration("gen-b")
			} else {
				m.setAgentGeneration("gen-a")
			}
		}
	}()

	close(start)
	workerWG.Wait()
	close(stop)
	writerWG.Wait()

	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.tasks) == 0 {
		t.Fatal("no tasks retained")
	}
	for _, task := range m.tasks {
		if task.Binding.AgentGeneration != task.Public.AgentGeneration {
			t.Fatalf("task %s has a torn identity copy: binding=%q public=%q",
				task.ID, task.Binding.AgentGeneration, task.Public.AgentGeneration)
		}
	}
}
