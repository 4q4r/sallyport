package rdp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// Managed selection is intentionally small and explicit. File reads and
// downloads have no bounded size known to the controller, and shell/scrape/
// event-log text is unbounded in principle; everything else stays
// request-owned because it is proven small by its typed contract.
var managedSources = map[string]bool{
	"FileRead":     true,
	"FileDownload": true,
	"Shell":        true,
	"Scrape":       true,
	"EventLog":     true,
}

const defaultOperationHistory = 100

type managedOperation struct {
	id       contract.OperationID
	binding  contract.Binding
	public   contract.PublicBinding
	owner    contract.PrincipalID
	tool     contract.ToolName
	task     contract.TaskID
	ep       *endpoint
	writer   OutputWriter
	created  time.Time
	run      time.Time
	absolute time.Time

	mu     sync.Mutex
	state  contract.State
	result contract.ResultInfo
	fault  *contract.Fault

	// done closes once the operation reached a terminal state and its
	// admission slot was returned. Endpoint replacement and revocation join
	// exactly their own operations on it.
	done chan struct{}
	once sync.Once
}

// publicState projects one internal operation or task state onto the published
// vocabulary. Only the pre-launch name differs: the internal machine keeps
// comparing "pending", while a public DTO may only carry a value the contract
// state enum publishes.
func publicState(state contract.State) contract.State {
	if state == "pending" {
		return "prepared"
	}
	return state
}

func (o *managedOperation) snapshot() contract.OperationInfo {
	o.mu.Lock()
	defer o.mu.Unlock()
	info := contract.OperationInfo{
		ID:               o.id,
		Binding:          o.public,
		State:            publicState(o.state),
		TaskID:           o.task,
		Result:           o.result,
		CreatedAt:        o.created,
		AbsoluteDeadline: o.absolute,
	}
	if !o.run.IsZero() {
		deadline := o.run
		info.RunDeadline = &deadline
	}
	if o.fault != nil {
		fault := *o.fault
		info.Fault = &fault
	}
	return info
}

func (o *managedOperation) mark(state contract.State) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.state = state
}

// recordEarlyResult publishes the result reference as soon as the output is
// discoverable, so a consumer can drain pages while production continues. It
// never overwrites the terminal result recorded by finishOperation.
func (o *managedOperation) recordEarlyResult(result contract.ResultInfo) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state == "completed" || o.state == "failed" || o.state == "cancelled" {
		return
	}
	o.result = result
}

func (o *managedOperation) active() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.state == "pending" || o.state == "running"
}

// claimForLaunch serializes a concurrent cancel against local admission. The
// admission callback runs under the operation lock, so a cancel either
// observes no admitted task and prevents the launch, or observes the admitted
// task id and cancels exactly that task. The third result is false when the
// operation was already cancelled and nothing may be launched.
func (o *managedOperation) claimForLaunch(admit func() (contract.TaskID, error)) (contract.TaskID, error, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state != "pending" && o.state != "running" {
		return "", nil, false
	}
	task, err := admit()
	if err == nil {
		o.task = task
	}
	return task, err, true
}

// cancelIfActive marks a live operation cancelled and returns the task it
// already admitted, if any. The gate runs under the operation lock immediately
// before the state mutation; a denied gate leaves the operation running. A nil
// task means cancellation won the race against admission and claimForLaunch
// will refuse to launch.
func (o *managedOperation) cancelIfActive(call contract.Call) (contract.TaskID, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.state != "pending" && o.state != "running" {
		return "", false, nil
	}
	receipt := contract.CancelReceipt{Reference: string(o.id), State: "cancelled"}
	if err := contract.CheckEffect(call, "cancel", receipt); err != nil {
		return "", false, err
	}
	o.state = "cancelled"
	return o.task, true, nil
}

// admitOperation reserves one operation record after the caller already
// reserved its output and task. The Add shares the closed check with Close, so
// no admission can start a Wait that already observed a zero counter.
func (s *Service) admitOperation(call contract.Call, ep *endpoint, tool contract.ToolName, writer OutputWriter, runDeadline, absolute time.Time) (*managedOperation, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("rdp: service is closed")
	}
	s.opsWG.Add(1)
	s.mu.Unlock()

	id, err := s.newPublicID()
	if err != nil {
		s.opsWG.Done()
		return nil, err
	}
	now := s.deps.Clock.Now()
	op := &managedOperation{
		id:       contract.OperationID(id),
		binding:  ep.binding,
		public:   ep.public,
		owner:    ep.binding.Owner.Principal,
		tool:     tool,
		ep:       ep,
		writer:   writer,
		created:  now,
		run:      runDeadline,
		absolute: absolute,
		state:    "pending",
		done:     make(chan struct{}),
	}

	s.opsMu.Lock()
	if max := s.opts.Limits.RDP.MaxOperations; max > 0 && uint32(s.activeOperationsLocked()) >= max {
		s.opsMu.Unlock()
		s.opsWG.Done()
		return nil, fmt.Errorf("rdp: too many managed operations (limit %d)", max)
	}
	// The gate runs under the registry lock immediately before the ID becomes
	// visible, so a denied operation never enters the map and its reserved
	// WaitGroup slot is released here.
	if err := contract.CheckEffect(call, "operation", op.snapshot()); err != nil {
		s.opsMu.Unlock()
		s.opsWG.Done()
		return nil, err
	}
	s.ops[op.id] = op
	s.pruneOperationsLocked()
	s.opsMu.Unlock()
	return op, nil
}

func (s *Service) activeOperationsLocked() int {
	count := 0
	for _, op := range s.ops {
		if op.active() {
			count++
		}
	}
	return count
}

func (s *Service) pruneOperationsLocked() {
	limit := int(s.opts.Limits.RDP.MaxTaskHistory)
	if limit <= 0 {
		limit = defaultOperationHistory
	}
	var done []*managedOperation
	for _, op := range s.ops {
		if !op.active() {
			done = append(done, op)
		}
	}
	if len(done) <= limit {
		return
	}
	slices.SortFunc(done, func(a, b *managedOperation) int { return a.created.Compare(b.created) })
	for _, op := range done[:len(done)-limit] {
		delete(s.ops, op.id)
	}
}

func (s *Service) findOperation(owner contract.PrincipalID, id contract.OperationID) *managedOperation {
	s.opsMu.Lock()
	defer s.opsMu.Unlock()
	op := s.ops[id]
	if op == nil || op.owner != owner {
		return nil
	}
	return op
}

// declareUndelivered marks a failure that provably produced no effect because
// the call never reached the agent. The original text stays the actionable
// cause, while the bounded transport code tells the MCP boundary the outcome is
// known instead of outcome_unknown. A context ending or an error that already
// declares a fault or code is returned unchanged: those carry a more precise
// public code and must not be masked.
func declareUndelivered(err error) error {
	if err == nil {
		return nil
	}
	var fault *contract.Fault
	var coded interface{ ErrorCode() contract.ErrorCode }
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.As(err, &fault) ||
		errors.As(err, &coded) {
		return err
	}
	return errors.Join(err, &contract.Fault{Code: "connection_lost"})
}

// faultForError maps a worker failure onto the closed public fault set. A
// fault produced by the wire keeps its canonical code; context endings and
// transport failures get their fixed code. Raw error text never enters a
// public fault, because the boundary canonicalizes messages anyway.
func faultForError(err error) *contract.Fault {
	var f *contract.Fault
	if errors.As(err, &f) {
		return f
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return &contract.Fault{Code: "deadline_exceeded"}
	case errors.Is(err, context.Canceled):
		return &contract.Fault{Code: "cancelled"}
	}
	return &contract.Fault{Code: "connection_lost"}
}

// finishOperation records the terminal state exactly once. The caller owns the
// matching WaitGroup slot from admission.
func (s *Service) finishOperation(op *managedOperation, state contract.State, result contract.ResultInfo, fault *contract.Fault) {
	op.mu.Lock()
	if op.state != "completed" && op.state != "failed" && op.state != "cancelled" {
		op.state = state
	}
	op.result = result
	if fault != nil {
		op.fault = fault
	}
	op.mu.Unlock()
	op.once.Do(func() { close(op.done) })
	s.opsWG.Done()
}

// OperationStatus returns one operation owned by the caller. A foreign or
// unknown id is an error, never an empty success.
func (s *Service) OperationStatus(ctx context.Context, owner contract.Owner, id contract.OperationID) (contract.OperationInfo, error) {
	if err := ctx.Err(); err != nil {
		return contract.OperationInfo{}, err
	}
	if err := s.ready(); err != nil {
		return contract.OperationInfo{}, err
	}
	if !validOpaqueID(string(id)) {
		return contract.OperationInfo{}, fmt.Errorf("rdp: operation id %q is not a public handle", id)
	}
	op := s.findOperation(owner.Principal, id)
	if op == nil {
		return contract.OperationInfo{}, fmt.Errorf("rdp: operation %q not found", id)
	}
	return op.snapshot(), nil
}

// Operations lists the caller's operations newest first with a stable cursor.
// Reading never renews a run or absolute deadline.
func (s *Service) Operations(ctx context.Context, owner contract.Owner, q contract.ListQuery) (contract.OperationPage, error) {
	if err := ctx.Err(); err != nil {
		return contract.OperationPage{}, err
	}
	if err := s.ready(); err != nil {
		return contract.OperationPage{}, err
	}
	if q.Limit < 0 {
		return contract.OperationPage{}, errors.New("rdp: limit must not be negative")
	}
	s.opsMu.Lock()
	items := make([]contract.OperationInfo, 0, len(s.ops))
	for _, op := range s.ops {
		if op.owner == owner.Principal {
			items = append(items, op.snapshot())
		}
	}
	s.opsMu.Unlock()
	slices.SortFunc(items, func(a, b contract.OperationInfo) int {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return strings.Compare(string(b.ID), string(a.ID))
		}
		return b.CreatedAt.Compare(a.CreatedAt)
	})
	limit := q.Limit
	if limit == 0 {
		limit = 50
	}
	start := 0
	if q.Cursor != "" {
		found := false
		for i, item := range items {
			if contract.Cursor(item.ID) == q.Cursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return contract.OperationPage{}, &staleCursorError{cursor: q.Cursor}
		}
	}
	if start > len(items) {
		start = len(items)
	}
	end := min(start+int(limit), len(items))
	page := contract.OperationPage{Items: append([]contract.OperationInfo(nil), items[start:end]...), Limit: limit}
	if end < len(items) && end > start {
		page.NextCursor = contract.Cursor(items[end-1].ID)
	}
	return page, nil
}

// CancelOperation stops one operation and its task. A terminal operation is
// reported as-is instead of pretending a second cancellation happened.
func (s *Service) CancelOperation(ctx context.Context, call contract.Call, id contract.OperationID) (contract.CancelReceipt, error) {
	if err := ctx.Err(); err != nil {
		return contract.CancelReceipt{}, err
	}
	if err := s.ready(); err != nil {
		return contract.CancelReceipt{}, err
	}
	if !validOpaqueID(string(id)) {
		return contract.CancelReceipt{}, fmt.Errorf("rdp: operation id %q is not a public handle", id)
	}
	op := s.findOperation(call.Owner.Principal, id)
	if op == nil {
		return contract.CancelReceipt{}, fmt.Errorf("rdp: operation %q not found", id)
	}
	task, cancelled, err := op.cancelIfActive(call)
	if err != nil {
		return contract.CancelReceipt{}, err
	}
	if !cancelled {
		return contract.CancelReceipt{Reference: string(id), State: op.snapshot().State}, nil
	}
	if task != "" {
		// The operation gate above already authorized this cancellation; the
		// consequent task stop is not a second public effect.
		if _, err := op.ep.manager.cancelTask(nil, call.Owner.Principal, task); err != nil {
			// The task may have finished between the state update and the
			// cancel; the operation is still stopped locally and reports its
			// state.
			logf("rdp: cancelling operation %s: %v", id, err)
		}
	}
	return contract.CancelReceipt{Reference: string(id), State: "cancelled"}, nil
}

// cancelEndpointOperations stops every live operation bound to one endpoint
// before that endpoint (and its agent association) is replaced or closed.
func (s *Service) cancelEndpointOperations(ep *endpoint) {
	s.opsMu.Lock()
	var victims []*managedOperation
	for _, op := range s.ops {
		if op.ep == ep && op.active() {
			victims = append(victims, op)
		}
	}
	s.opsMu.Unlock()
	for _, op := range victims {
		op.mark("cancelled")
	}
}

// cancelAllOperations is the shutdown pass: every live operation is marked
// cancelled; the service life cancellation reaches each worker and opsWG joins
// them before Close returns.
func (s *Service) cancelAllOperations() {
	s.opsMu.Lock()
	var victims []*managedOperation
	for _, op := range s.ops {
		if op.active() {
			victims = append(victims, op)
		}
	}
	s.opsMu.Unlock()
	for _, op := range victims {
		op.mark("cancelled")
	}
}

// managedCandidate decides whether one call must leave the request-owned path.
// local_path uploads/downloads stay direct redirected-drive copies: their file
// bytes never enter a JSON frame, an output page or a wire chunk.
func (ep *endpoint) managedCandidate(source string, args arguments) bool {
	if ep.mode != modeRemote || ep.proxy == nil {
		return false
	}
	if !managedSources[source] {
		return false
	}
	if (source == "FileUpload" || source == "FileDownload") && args.has("local_path") {
		return false
	}
	return true
}

// invokeManaged prepares the output/task/operation association, admits it
// once, publishes the early handles and lets process-owned workers finish the
// transfer after the reply is gone. It returns handled=false to fall back to
// the legacy inline path when no v1 agent is available.
func (s *Service) invokeManaged(ctx context.Context, call contract.Call, ep *endpoint, req toolargs.RDPRequest, args arguments, timeout time.Duration) (contract.RDPReply, bool, error) {
	if s.deps.Outputs == nil {
		return contract.RDPReply{}, false, nil
	}
	wire, err := ep.proxy.wireSession(ctx, s.opts.Limits.RDP.ConnectTimeout, s.opts.Generation, int(s.uploadBudget()))
	if err != nil {
		if ctx.Err() != nil {
			return contract.RDPReply{}, true, ctx.Err()
		}
		// A legacy agent, a closed channel or an unreachable agent keeps the
		// reviewed request-owned path; the call itself reports a real failure.
		return contract.RDPReply{}, false, nil
	}
	writer, err := s.deps.Outputs.Prepare(ctx, ep.binding, nil)
	if err != nil {
		return contract.RDPReply{}, true, err
	}
	now := s.deps.Clock.Now()
	absolute := now.Add(s.maxDeadlineFor(contractToSource[req.Name], timeout))
	effective := timeout
	if deadline := now.Add(timeout); absolute.Before(deadline) {
		effective = absolute.Sub(now)
	}
	if effective <= 0 {
		_ = writer.Abort(context.Background())
		return contract.RDPReply{}, true, errors.New("rdp: the operation deadline has already passed")
	}
	op, err := s.admitOperation(call, ep, req.Name, writer, now.Add(effective), absolute)
	if err != nil {
		_ = writer.Abort(context.Background())
		return contract.RDPReply{}, true, err
	}
	procCtx, procCancel := context.WithCancel(s.life)
	start := make(chan contract.TaskID, 1)
	argsMap := map[string]any(args)
	work := func(runCtx context.Context) (toolResult, error) {
		var taskID contract.TaskID
		select {
		case <-runCtx.Done():
			return toolResult{}, runCtx.Err()
		case taskID = <-start:
		}
		op.mark("running")
		if err := wire.managedResult(runCtx, op.id, taskID, req.Name, argsMap, writer); err != nil {
			return toolResult{}, err
		}
		return toolResult{}, nil
	}
	var (
		run      *taskRun
		taskInfo contract.TaskInfo
	)
	_, err, admitted := op.claimForLaunch(func() (contract.TaskID, error) {
		launched, info, launchErr := ep.manager.launch(procCtx, gateFor(call), req.Name, contractToSource[req.Name], effective, nil, work)
		if launchErr != nil {
			return "", launchErr
		}
		run, taskInfo = launched, info
		return info.ID, nil
	})
	if !admitted {
		procCancel()
		_ = writer.Abort(context.Background())
		s.finishOperation(op, "cancelled", writer.Info(), nil)
		return contract.RDPReply{}, true, errors.New("rdp: the operation was cancelled before admission")
	}
	if err != nil {
		procCancel()
		_ = writer.Abort(context.Background())
		// Admission failed before any invocation. A full task budget is
		// queue_full; a gate refusal is already a canonical fault
		// (response_budget) and must not be relabelled as saturation.
		admissionFault := &contract.Fault{Code: "queue_full"}
		var gateFault *contract.Fault
		if errors.As(err, &gateFault) {
			admissionFault = gateFault
		}
		s.finishOperation(op, "failed", writer.Info(), admissionFault)
		return contract.RDPReply{}, true, err
	}
	// The result becomes visible only after every reservation succeeded: a
	// consumer can never observe an admitted result whose operation or task
	// slot does not exist.
	if err := writer.Publish(); err != nil {
		procCancel()
		_ = writer.Abort(context.Background())
		// Publication is the last reservation; its failure is already a
		// canonical output fault (cancelled/invalid_argument), so the
		// operation mirrors that code instead of inventing a raw-text one.
		s.finishOperation(op, "failed", writer.Info(), faultForError(err))
		return contract.RDPReply{}, true, err
	}
	// The result reference is part of the early handles: a consumer must be
	// able to drain pages while production continues, because a result larger
	// than the unread quota otherwise waits for acknowledgements that can never
	// arrive. The terminal pass still owns the final state and integrity.
	op.recordEarlyResult(writer.Info())
	start <- taskInfo.ID
	go func() {
		<-run.done
		info := writer.Info()
		state := contract.State("completed")
		var fault *contract.Fault
		switch {
		case run.err != nil:
			// A transport or cancellation failure leaves the result unfinished:
			// abort it so a consumer never sees a partial result as complete.
			state = "failed"
			fault = faultForError(run.err)
			_ = writer.Abort(context.Background())
		case info.State == "failed":
			// The producer finished the result as an error (a tool-level failure
			// is a result, not a protocol fault); the operation mirrors the
			// state and carries no fault of its own.
			state = "failed"
		case info.State == "cancelled":
			state = "cancelled"
		}
		if current, ok := ep.manager.get(call.Owner.Principal, taskInfo.ID); ok && current.State == "cancelled" {
			state = "cancelled"
			fault = nil
			_ = writer.Abort(context.Background())
		}
		s.finishOperation(op, state, writer.Info(), fault)
		procCancel()
	}()
	info := op.snapshot()
	return contract.RDPReply{Task: &taskInfo, Operation: &info}, true, nil
}

// maxDeadlineFor returns the immutable absolute budget of one source. The
// caller-selected timeout is already bounded by this value; the operation
// records it so a late status read never reports a shortened run.
func (s *Service) maxDeadlineFor(source string, timeout time.Duration) time.Duration {
	limit := s.opts.Limits.RDP.ToolTimeoutMax
	if source == "Shell" && s.opts.Limits.RDP.ShellTimeoutMax > 0 {
		limit = s.opts.Limits.RDP.ShellTimeoutMax
	}
	if limit <= 0 {
		return timeout
	}
	return time.Duration(limit)
}

// joinEndpointOperations waits for the operations bound to one endpoint. The
// caller has already marked them cancelled and cancelled their tasks; the wait
// is what makes endpoint replacement and revocation synchronous instead of
// leaving a worker behind.
func (s *Service) joinEndpointOperations(ctx context.Context, ep *endpoint) error {
	s.opsMu.Lock()
	var live []*managedOperation
	for _, op := range s.ops {
		if op.ep == ep {
			select {
			case <-op.done:
			default:
				live = append(live, op)
			}
		}
	}
	s.opsMu.Unlock()
	for _, op := range live {
		select {
		case <-op.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Service) uploadBudget() uint32 {
	if limit := s.opts.Limits.Input.MaxUploads; limit > 0 {
		return limit
	}
	if limit := s.opts.Limits.RDP.MaxTransfers; limit > 0 {
		return limit
	}
	return 8
}
