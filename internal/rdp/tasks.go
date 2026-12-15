package rdp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

// Tools are grouped by what they contend on, and each group gets its own
// concurrency budget. Desktop work is exclusive: two agents moving the mouse at
// once produce nonsense, so the mouse is a single-holder resource.
type toolCategory string

const (
	catDesktop toolCategory = "desktop"
	catFile    toolCategory = "file"
	catQuery   toolCategory = "query"
	catShell   toolCategory = "shell"
	catNetwork toolCategory = "network"
)

var categoryLimits = map[toolCategory]int{
	catDesktop: 1,
	catFile:    5,
	catQuery:   10,
	catShell:   3,
	catNetwork: 5,
}

var toolCategories = map[string]toolCategory{
	"Snapshot": catDesktop, "AnnotatedSnapshot": catDesktop, "Click": catDesktop,
	"Type": catDesktop, "Scroll": catDesktop, "Move": catDesktop,
	"Shortcut": catDesktop, "FocusWindow": catDesktop, "MinimizeAll": catDesktop,
	"App": catDesktop, "OCR": catDesktop, "ScreenRecord": catDesktop,
	"LockScreen": catDesktop, "Wait": catDesktop,

	"FileRead": catFile, "FileWrite": catFile, "FileList": catFile,
	"FileSearch": catFile, "FileDownload": catFile, "FileUpload": catFile,

	"GetSystemInfo": catQuery, "GetClipboard": catQuery, "SetClipboard": catQuery,
	"ListProcesses": catQuery, "KillProcess": catQuery, "Notification": catQuery,
	"PlaySound": catQuery, "ReconnectSession": catQuery,
	"RegRead": catQuery, "RegWrite": catQuery,
	"ServiceList": catQuery, "ServiceStart": catQuery, "ServiceStop": catQuery,
	"TaskList": catQuery, "TaskCreate": catQuery, "TaskDelete": catQuery,
	"EventLog": catQuery,

	"Shell": catShell, "Scrape": catShell,

	"Ping": catNetwork, "PortCheck": catNetwork, "NetConnections": catNetwork,
}

func categoryFor(tool string) toolCategory {
	if c, ok := toolCategories[tool]; ok {
		return c
	}
	return catQuery
}

type taskStatus string

const (
	statusPending   taskStatus = "pending"
	statusRunning   taskStatus = "running"
	statusCompleted taskStatus = "completed"
	statusFailed    taskStatus = "failed"
	statusCancelled taskStatus = "cancelled"
)

type taskInfo struct {
	ID          contract.TaskID
	Tool        contract.ToolName
	Source      string
	Category    toolCategory
	Status      taskStatus
	OperationID contract.OperationID
	Binding     contract.Binding
	Public      contract.PublicBinding
	Duration    *float64
	Error       string

	createdAt   time.Time
	startedAt   time.Time
	completedAt time.Time
	cancel      context.CancelFunc
}

// snapshot returns a copy safe to hand out; the caller holds no lock on it.
func (t *taskInfo) snapshot() taskInfo {
	out := *t
	if !t.startedAt.IsZero() {
		end := t.completedAt
		if end.IsZero() {
			end = time.Now()
		}
		d := end.Sub(t.startedAt).Round(10 * time.Millisecond).Seconds()
		out.Duration = &d
	}
	out.cancel = nil
	return out
}

// toContract projects the internal task record onto the public IF-1 value.
func (t taskInfo) toContract() contract.TaskInfo {
	out := contract.TaskInfo{
		ID:          t.ID,
		Binding:     t.Public,
		OperationID: t.OperationID,
		Tool:        t.Tool,
		Category:    string(t.Category),
		State:       publicState(contract.State(t.Status)),
		CreatedAt:   t.createdAt,
	}
	if !t.startedAt.IsZero() {
		started := t.startedAt
		out.StartedAt = &started
	}
	if !t.completedAt.IsZero() {
		completed := t.completedAt
		out.CompletedAt = &completed
	}
	if t.Error != "" {
		out.Fault = &contract.Fault{Code: "task_failed", Message: t.Error}
	}
	return out
}

const (
	defaultMaxPendingTasks = 64
	defaultMaxTaskHistory  = 100
	defaultAcquireTimeout  = 30 * time.Second
)

// taskManager is one endpoint's bounded task registry. It is never a package
// singleton: each locally-owned target, remote connection and served agent
// channel has its own manager, and every record carries the authenticated
// owner/binding it was created under.
type taskManager struct {
	mu         sync.Mutex
	tasks      map[contract.TaskID]*taskInfo
	sems       map[toolCategory]chan struct{}
	maxPending int
	maxHistory int
	binding    contract.Binding
	public     contract.PublicBinding
	newID      func() (string, error)
	now        func() time.Time
}

func newTaskManager(limits contract.Limits, binding contract.Binding, sharedDesktop chan struct{}, newID func() (string, error), now func() time.Time) *taskManager {
	sems := make(map[toolCategory]chan struct{}, len(categoryLimits))
	for cat, limit := range categoryLimits {
		sems[cat] = make(chan struct{}, limit)
	}
	if sharedDesktop != nil {
		sems[catDesktop] = sharedDesktop
	}
	maxPending := int(limits.RDP.MaxPendingTasks)
	if maxPending <= 0 {
		maxPending = defaultMaxPendingTasks
	}
	maxHistory := int(limits.RDP.MaxTaskHistory)
	if maxHistory <= 0 {
		maxHistory = defaultMaxTaskHistory
	}
	if newID == nil {
		newID = newTaskID
	}
	if now == nil {
		now = time.Now
	}
	return &taskManager{
		tasks:      map[contract.TaskID]*taskInfo{},
		sems:       sems,
		maxPending: maxPending,
		maxHistory: maxHistory,
		binding:    binding,
		public:     publicBinding(binding),
		newID:      newID,
		now:        now,
	}
}

// validOpaqueID reports whether a public handle has the exact shape the shared
// IF-1 validator accepts: 32 lowercase hex characters. Raw agent-internal ids
// are rejected everywhere rather than being forwarded.
func validOpaqueID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

// newTaskID returns the 32 lowercase hex characters the shared IF-1 validator
// requires of every opaque handle: task ids, connection ids, local target refs.
func newTaskID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating a task id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// run executes fn under the tool's category budget, tracking it as a task so
// TaskStatus and CancelTask can see it. The timeout is the caller-selected
// per-tool budget; there is no hidden package-wide wrapper.
//
// sharedLock overrides the desktop semaphore for one call. Remote endpoints use
// it on controller-local desktop operations so two connections never fight
// over the same physical mouse, while their agent-side work stays concurrent.
func (m *taskManager) run(ctx context.Context, tool contract.ToolName, source string, timeout time.Duration, sharedLock chan struct{}, fn func(context.Context) (toolResult, error)) (toolResult, contract.TaskInfo, error) {
	task, runCtx, cancel, err := m.admit(ctx, nil, tool, source, timeout)
	if err != nil {
		return toolResult{}, contract.TaskInfo{}, err
	}
	defer cancel()
	result, err := m.execute(runCtx, task, source, sharedLock, fn)
	if err != nil {
		return toolResult{}, m.view(task), err
	}
	return result, m.view(task), nil
}

// taskRun is one admitted task executing independently of the reply that
// published it. The goroutine closes done after storing result/err; the
// channel close is the happens-before edge for those fields.
type taskRun struct {
	task   *taskInfo
	done   chan struct{}
	result toolResult
	err    error
}

// launch admits one task and starts it without waiting. Managed operations use
// it so a handler return is never mistaken for task completion: the task stays
// running until the transfer/integrity worker actually ends.
func (m *taskManager) launch(ctx context.Context, gate effectCheck, tool contract.ToolName, source string, timeout time.Duration, sharedLock chan struct{}, fn func(context.Context) (toolResult, error)) (*taskRun, contract.TaskInfo, error) {
	task, runCtx, cancel, err := m.admit(ctx, gate, tool, source, timeout)
	if err != nil {
		return nil, contract.TaskInfo{}, err
	}
	run := &taskRun{task: task, done: make(chan struct{})}
	info := m.view(task)
	go func() {
		defer cancel()
		defer close(run.done)
		run.result, run.err = m.execute(runCtx, task, source, sharedLock, fn)
	}()
	return run, info, nil
}

// admit creates and publishes one task under the registry lock, copying the
// endpoint identity and installing the cancel hook in the same critical
// section so no cancel can miss the insert. A gate is required only where the
// published task is a public effect in its own right (managed admission); the
// request-owned path passes nil because its task record is incidental
// bookkeeping for a reply that is gated elsewhere, and the served agent has no
// controller Call at all.
func (m *taskManager) admit(ctx context.Context, gate effectCheck, tool contract.ToolName, source string, timeout time.Duration) (*taskInfo, context.Context, context.CancelFunc, error) {
	cat := categoryFor(source)
	rawID, err := m.newID()
	if err != nil {
		return nil, nil, nil, err
	}
	task := &taskInfo{
		ID: contract.TaskID(rawID), Tool: tool, Source: source, Category: cat,
		Status: statusPending, createdAt: m.now(),
	}
	runCtx, cancel := context.WithCancel(ctx)
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}

	m.mu.Lock()
	if m.pendingLocked() >= m.maxPending {
		m.mu.Unlock()
		cancel()
		return nil, nil, nil, fmt.Errorf("too many pending RDP tasks (limit %d)", m.maxPending)
	}
	// Copy the endpoint identity in the same critical section that publishes the
	// task. setAgentGeneration replaces both fields under m.mu, so reading them
	// before the lock would publish a task whose private binding and public
	// projection can disagree.
	task.Binding = m.binding
	task.Public = m.public
	// Install the cancel hook in the same critical section that publishes the
	// task, so a cancel that races the insert can never miss it.
	task.cancel = cancel
	if gate != nil {
		if err := gate("task", task.snapshot().toContract()); err != nil {
			m.mu.Unlock()
			cancel()
			return nil, nil, nil, err
		}
	}
	m.tasks[task.ID] = task
	m.pruneLocked()
	m.mu.Unlock()
	return task, runCtx, cancel, nil
}

// execute acquires the category budget, records start/finish transitions and
// runs the handler. Errors are already prefixed with the source name so the
// client-visible text matches every legacy path.
func (m *taskManager) execute(runCtx context.Context, task *taskInfo, source string, sharedLock chan struct{}, fn func(context.Context) (toolResult, error)) (toolResult, error) {
	sem := m.sems[task.Category]
	if task.Category == catDesktop && sharedLock != nil {
		sem = sharedLock
	}
	acquireCtx, acquireCancel := context.WithTimeout(runCtx, defaultAcquireTimeout)
	defer acquireCancel()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-acquireCtx.Done():
		m.mu.Lock()
		cancelled := task.Status == statusCancelled
		m.mu.Unlock()
		if cancelled {
			return textResult("Cancelled before execution"), nil
		}
		if runCtx.Err() != nil {
			// The caller or the process canceled while the task was queued;
			// report the cancellation, not a misleading lock timeout.
			m.finish(task, statusFailed, runCtx.Err().Error())
			return toolResult{}, fmt.Errorf("%s error: %w", source, runCtx.Err())
		}
		msg := fmt.Sprintf("timeout waiting for the %s lock (another %s task is running)", task.Category, task.Category)
		m.finish(task, statusFailed, msg)
		return toolResult{}, fmt.Errorf("%s error: %s", source, msg)
	}

	m.mu.Lock()
	cancelled := task.Status == statusCancelled
	if !cancelled {
		task.Status = statusRunning
		task.startedAt = m.now()
	}
	m.mu.Unlock()
	if cancelled {
		return textResult("Cancelled before execution"), nil
	}

	result, err := fn(runCtx)
	if err != nil {
		m.finish(task, statusFailed, err.Error())
		return toolResult{}, fmt.Errorf("%s error: %w", source, err)
	}
	m.finish(task, statusCompleted, "")
	return result.withTaskID(string(task.ID)), nil
}

// view snapshots one task under the lock so a concurrent cancel cannot race the
// returned copy.
func (m *taskManager) view(task *taskInfo) contract.TaskInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.backfillLocked(task)
	return task.snapshot().toContract()
}

// backfillLocked binds the known agent generation onto a task before the task
// is exposed. The first agent-proxied task is published before the attach
// completes, so every read path and every late attach must project the current
// generation rather than a stale empty value. Caller holds m.mu.
func (m *taskManager) backfillLocked(task *taskInfo) {
	if task.Public.AgentGeneration == "" && m.public.AgentGeneration != "" {
		task.Public.AgentGeneration = m.public.AgentGeneration
	}
}

func (m *taskManager) finish(task *taskInfo, status taskStatus, errMsg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if task.Status != statusCancelled {
		task.Status = status
		task.Error = errMsg
	}
	// A proxied tool may have attached the agent after the task was created;
	// bind the generation before the task is ever exposed.
	m.backfillLocked(task)
	task.completedAt = m.now()
	m.pruneLocked()
}

// setAgentGeneration records the attached agent build for future tasks and
// backfills every task that is still in this manager's window, including a task
// that already finished while the attach was in flight.
func (m *taskManager) setAgentGeneration(generation contract.Generation) {
	if generation == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.binding.AgentGeneration = generation
	m.public.AgentGeneration = generation
	for _, task := range m.tasks {
		m.backfillLocked(task)
	}
}

func (m *taskManager) pendingLocked() int {
	count := 0
	for _, task := range m.tasks {
		if task.Status == statusPending || task.Status == statusRunning {
			count++
		}
	}
	return count
}

// errTaskNotFound marks an id that this registry does not own, so the facade
// can keep searching other endpoints without mistaking a denied gate for a
// foreign task.
var errTaskNotFound = errors.New("rdp: task not found")

// cancelTask stops one live task. The gate runs under the registry lock
// immediately before the status mutation; a denied gate leaves the task
// running and is returned to the caller unchanged.
func (m *taskManager) cancelTask(gate effectCheck, owner contract.PrincipalID, id contract.TaskID) (contract.TaskInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	task, ok := m.tasks[id]
	if !ok || task.Public.ServerGeneration == "" || task.Binding.Owner.Principal != owner {
		return contract.TaskInfo{}, fmt.Errorf("%w: %s", errTaskNotFound, id)
	}
	if task.Status != statusPending && task.Status != statusRunning {
		return contract.TaskInfo{}, fmt.Errorf("task %s is already %s", id, task.Status)
	}
	if gate != nil {
		receipt := contract.CancelReceipt{Reference: string(id), State: "cancelled"}
		if err := gate("cancel", receipt); err != nil {
			return contract.TaskInfo{}, err
		}
	}
	task.Status = statusCancelled
	task.completedAt = m.now()
	if task.cancel != nil {
		task.cancel()
	}
	m.backfillLocked(task)
	return task.snapshot().toContract(), nil
}

func (m *taskManager) cancelAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, task := range m.tasks {
		if task.Status == statusPending || task.Status == statusRunning {
			if task.cancel != nil {
				task.cancel()
			}
		}
	}
}

func (m *taskManager) get(owner contract.PrincipalID, id contract.TaskID) (contract.TaskInfo, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	task, ok := m.tasks[id]
	if !ok || task.Binding.Owner.Principal != owner {
		return contract.TaskInfo{}, false
	}
	m.backfillLocked(task)
	return task.snapshot().toContract(), true
}

// list returns tasks newest first, filtered by owner and status before any
// count, sort or page decision.
func (m *taskManager) list(owner contract.PrincipalID, statuses ...taskStatus) []contract.TaskInfo {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []contract.TaskInfo
	for task := range maps.Values(m.tasks) {
		if task.Binding.Owner.Principal != owner {
			continue
		}
		if len(statuses) > 0 && !slices.Contains(statuses, task.Status) {
			continue
		}
		m.backfillLocked(task)
		out = append(out, task.snapshot().toContract())
	}
	slices.SortFunc(out, func(a, b contract.TaskInfo) int {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return strings.Compare(string(b.ID), string(a.ID))
		}
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	return out
}

// pruneLocked trims finished tasks past maxHistory, oldest first. Caller holds
// m.mu.
func (m *taskManager) pruneLocked() {
	var done []*taskInfo
	for task := range maps.Values(m.tasks) {
		switch task.Status {
		case statusCompleted, statusFailed, statusCancelled:
			done = append(done, task)
		}
	}
	if len(done) <= m.maxHistory {
		return
	}
	slices.SortFunc(done, func(a, b *taskInfo) int { return a.createdAt.Compare(b.createdAt) })
	for _, task := range done[:len(done)-m.maxHistory] {
		delete(m.tasks, task.ID)
	}
}
