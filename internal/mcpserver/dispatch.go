package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// handle is the single tool handler. It decodes strict arguments, dispatches
// exactly one facade call, gates the receipt before any effect, emits
// request-scoped progress and bounds the final response.
func (s *Server) handle(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if err := s.errNilServer(); err != nil {
		return faultResult(&contract.Fault{Code: "invalid_argument"}), nil
	}
	if req == nil || req.Params == nil {
		return faultResult(&contract.Fault{Code: "invalid_argument"}), nil
	}
	name := contract.ToolName(req.Params.Name)
	if _, ok := s.registry[name]; !ok {
		return faultResult(&contract.Fault{Code: "invalid_argument", Field: "name"}), nil
	}
	envelope, exact := responseEnvelopeBytes(req.ID)
	if !exact {
		envelope = envelopeReserveBytes
	}
	ctx = withResponseEnvelope(ctx, envelope)
	ctx = withMeasureMemo(ctx)
	progress := requestProgress(ctx, req)
	defer progress.Finish()
	result, fault := s.dispatch(ctx, name, req.Params.Arguments, progress)
	if fault != nil {
		return faultResult(fault), nil
	}
	// The measurement every payload comes from is taken on an annotated result:
	// measureResult stamps _meta.serverInfo before serializing, and the SDK adds
	// that member itself only for 2026-07-28 sessions. A memo hit returns the
	// result without measuring again, so annotate unconditionally here: the
	// stamp is an idempotent map insert, the memo payload already counted those
	// bytes, and a legacy-protocol session keeps the exact pre-change wire.
	s.annotateResult(result)
	payload, measured := measureMemoFrom(ctx).payloadFor(result.StructuredContent)
	if !measured {
		var err error
		payload, err = s.measureResult(result)
		if err != nil {
			return faultResult(&contract.Fault{Code: "integrity_failed"}), nil
		}
	}
	if !fitsWire(payload, envelope, s.limits.Output.MaxResponseBytes) {
		return faultResult(&contract.Fault{Code: "response_budget"}), nil
	}
	return result, nil
}

// dispatch routes one tool. The lifecycle tools have dedicated adapters; the
// 45 preserved RDP capabilities share the typed Invoke path.
func (s *Server) dispatch(ctx context.Context, name contract.ToolName, raw json.RawMessage, progress *progressTracker) (*mcp.CallToolResult, *contract.Fault) {
	if _, preserved := preservedRDP[name]; !preserved {
		return s.dispatchLifecycle(ctx, name, raw, progress)
	}
	request, err := toolargs.DecodeRDP(name, raw, s.limits)
	if err != nil {
		return nil, decodeFault(err)
	}
	if fault := s.preflightReply(ctx); fault != nil {
		return nil, fault
	}
	if cancel, ok := request.Arguments.(toolargs.TaskCancelArgs); ok {
		if fault := s.preflightMutation(ctx, "cancel", string(cancel.TaskID)); fault != nil {
			return nil, fault
		}
	}
	reply, err := s.deps.RDP.Invoke(ctx, s.call(ctx), request)
	if err != nil {
		return nil, facadeFault(err)
	}
	result, err := successResult(reply)
	if err != nil {
		return nil, &contract.Fault{Code: "integrity_failed"}
	}
	return result, nil
}

// dispatchLifecycle routes the 30 additional lifecycle tools. Unknown names are
// impossible at this point because registration validated the inventory.
func (s *Server) dispatchLifecycle(ctx context.Context, name contract.ToolName, raw json.RawMessage, progress *progressTracker) (*mcp.CallToolResult, *contract.Fault) {
	switch name {
	case "ssh_execute":
		request, err := toolargs.DecodeSSHExecute(raw, s.limits)
		if err != nil {
			return nil, decodeFault(err)
		}
		job, err := s.deps.SSH.Execute(ctx, s.call(ctx), request)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(job)
	case "ssh_output_read":
		return s.readSSHOutput(ctx, raw, progress)
	case "rdp_output_read":
		return s.readRDPOutput(ctx, raw)
	}

	values, err := toolargs.DecodeFields(name, raw, s.limits)
	if err != nil {
		return nil, decodeFault(err)
	}
	call := s.call(ctx)
	owner := s.owner
	switch name {
	case "targets_list":
		page, err := s.deps.Targets.Targets(ctx, owner, listQuery(values))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(page)
	case "ssh_connect":
		selection := contract.TargetSelection{TargetID: contract.TargetID(stringField(values, "target_id"))}
		if selection.TargetID == "" {
			selection.Raw = &contract.RawSSH{
				Host:          stringField(values, "host"),
				Port:          uint16(intField(values, "port")),
				Username:      stringField(values, "username"),
				CredentialRef: contract.CredentialRef(stringField(values, "credential_ref")),
			}
		}
		info, err := s.deps.SSH.Connect(ctx, call, selection)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_reconnect":
		info, err := s.deps.SSH.Reconnect(ctx, call, contract.ConnectionID(stringField(values, "connection_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_close":
		info, err := s.deps.SSH.CloseConnection(ctx, call, contract.ConnectionID(stringField(values, "connection_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_connections":
		page, err := s.deps.SSH.Connections(ctx, owner, listQuery(values))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(page)
	case "ssh_job_status":
		job, err := s.deps.SSH.JobStatus(ctx, owner, contract.JobID(stringField(values, "job_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(job)
	case "ssh_jobs":
		page, err := s.deps.SSH.Jobs(ctx, owner, contract.ConnectionID(stringField(values, "connection_id")), listQuery(values))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(page)
	case "ssh_job_cancel":
		receipt, err := s.deps.SSH.CancelJob(ctx, call, contract.JobID(stringField(values, "job_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(receipt)
	case "ssh_jobs_resume":
		ids, fault := jobIDs(values)
		if fault != nil {
			return nil, fault
		}
		receipt, err := s.deps.SSH.Resume(ctx, call, contract.ConnectionID(stringField(values, "connection_id")), ids)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(receipt)
	case "ssh_upload_begin":
		digest, fault := digestField(values, "sha256")
		if fault != nil {
			return nil, fault
		}
		info, err := s.deps.CommandUploads.BeginCommandUpload(ctx, call, contract.ConnectionID(stringField(values, "connection_id")), intField(values, "size_bytes"), digest)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_upload_chunk":
		chunk, fault := uploadChunk(values)
		if fault != nil {
			return nil, fault
		}
		receipt, err := s.deps.CommandUploads.CommandUploadChunk(ctx, call, chunk)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(receipt)
	case "ssh_upload_commit":
		info, err := s.deps.CommandUploads.CommitCommandUpload(ctx, call, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_upload_abort":
		info, err := s.deps.CommandUploads.AbortCommandUpload(ctx, call, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "ssh_upload_status":
		info, err := s.deps.CommandUploads.CommandUploadStatus(ctx, owner, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_connect":
		if fault := s.preflightMutation(ctx, "connection", ""); fault != nil {
			return nil, fault
		}
		info, err := s.deps.RDP.Connect(ctx, call, contract.TargetID(stringField(values, "target_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_close":
		info, err := s.deps.RDP.CloseConnection(ctx, call, contract.ConnectionID(stringField(values, "connection_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_connections":
		page, err := s.deps.RDP.Connections(ctx, owner, listQuery(values))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(page)
	case "rdp_local_target_open":
		if fault := s.preflightMutation(ctx, "local_target", ""); fault != nil {
			return nil, fault
		}
		info, err := s.deps.RDP.OpenLocalTarget(ctx, call, contract.TargetID(stringField(values, "target_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_operation_status":
		info, err := s.deps.RDP.OperationStatus(ctx, owner, contract.OperationID(stringField(values, "operation_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_operation_list":
		page, err := s.deps.RDP.Operations(ctx, owner, listQuery(values))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(page)
	case "rdp_operation_cancel":
		id := contract.OperationID(stringField(values, "operation_id"))
		if fault := s.preflightMutation(ctx, "cancel", string(id)); fault != nil {
			return nil, fault
		}
		receipt, err := s.deps.RDP.CancelOperation(ctx, call, id)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(receipt)
	case "rdp_output_status":
		info, err := s.deps.Results.Status(ctx, owner, contract.ResultRef(stringField(values, "result_ref")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_upload_begin":
		if fault := s.preflightMutation(ctx, "upload_begin", ""); fault != nil {
			return nil, fault
		}
		endpoint, fault := endpointOf(values)
		if fault != nil {
			return nil, fault
		}
		digest, fault := digestField(values, "sha256")
		if fault != nil {
			return nil, fault
		}
		info, err := s.deps.RDP.BeginUpload(ctx, call, endpoint, stringField(values, "path"), intField(values, "size_bytes"), digest)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_upload_chunk":
		chunk, fault := uploadChunk(values)
		if fault != nil {
			return nil, fault
		}
		if fault := s.preflightMutation(ctx, "upload_chunk", string(chunk.ID)); fault != nil {
			return nil, fault
		}
		receipt, err := s.deps.RDP.UploadChunk(ctx, call, chunk)
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(receipt)
	case "rdp_upload_commit":
		if fault := s.preflightMutation(ctx, "upload_commit", stringField(values, "upload_id")); fault != nil {
			return nil, fault
		}
		info, err := s.deps.RDP.CommitUpload(ctx, call, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_upload_abort":
		if fault := s.preflightMutation(ctx, "upload_abort", stringField(values, "upload_id")); fault != nil {
			return nil, fault
		}
		info, err := s.deps.RDP.AbortUpload(ctx, call, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	case "rdp_upload_status":
		info, err := s.deps.RDP.UploadStatus(ctx, owner, contract.UploadID(stringField(values, "upload_id")))
		if err != nil {
			return nil, facadeFault(err)
		}
		return s.success(info)
	default:
		return nil, &contract.Fault{Code: "invalid_argument", Field: "name"}
	}
}

// readSSHOutput binds the job to its retained result before reading, so a
// caller cannot read another job's output page by guessing a result reference.
func (s *Server) readSSHOutput(ctx context.Context, raw json.RawMessage, progress *progressTracker) (*mcp.CallToolResult, *contract.Fault) {
	values, err := toolargs.DecodeFields("ssh_output_read", raw, s.limits)
	if err != nil {
		return nil, decodeFault(err)
	}
	out, err := s.deps.SSH.JobStatus(ctx, s.owner, contract.JobID(stringField(values, "job_id")))
	if err != nil {
		return nil, facadeFault(err)
	}
	stream := contract.Stream(stringField(values, "stream"))
	found := false
	for _, info := range out.Output.Streams {
		if info.Block.Stream == stream {
			found = true
			break
		}
	}
	if !found {
		return nil, &contract.Fault{Code: "invalid_argument", Field: "stream"}
	}
	progress.Advance(0.5, "result resolved")
	return s.readPage(ctx, out.Output.Ref, contract.Cursor(stringField(values, "cursor")), intField(values, "page_bytes"))
}

func (s *Server) readRDPOutput(ctx context.Context, raw json.RawMessage) (*mcp.CallToolResult, *contract.Fault) {
	values, err := toolargs.DecodeFields("rdp_output_read", raw, s.limits)
	if err != nil {
		return nil, decodeFault(err)
	}
	return s.readPage(ctx, contract.ResultRef(stringField(values, "result_ref")), contract.Cursor(stringField(values, "cursor")), intField(values, "page_bytes"))
}

func (s *Server) readPage(ctx context.Context, ref contract.ResultRef, cursor contract.Cursor, pageBytes int64) (*mcp.CallToolResult, *contract.Fault) {
	if err := s.preflightPageSize(ctx, ref, cursor, pageBytes); err != nil {
		return nil, &contract.Fault{Code: "response_budget"}
	}
	page, err := s.deps.Results.Read(ctx, s.call(ctx), contract.PageRequest{Ref: ref, Cursor: cursor, PageBytes: &pageBytes})
	if err != nil {
		return nil, facadeFault(err)
	}
	return s.success(page)
}

func (s *Server) success(value any) (*mcp.CallToolResult, *contract.Fault) {
	result, err := successResult(value)
	if err != nil {
		return nil, &contract.Fault{Code: "integrity_failed"}
	}
	return result, nil
}

func listQuery(values map[string]any) contract.ListQuery {
	return contract.ListQuery{Cursor: contract.Cursor(stringField(values, "cursor")), Limit: int32(intField(values, "limit"))}
}

func endpointOf(values map[string]any) (contract.Endpoint, *contract.Fault) {
	endpoint := contract.Endpoint{
		ConnectionID:   contract.ConnectionID(stringField(values, "connection_id")),
		LocalTargetRef: contract.LocalTargetRef(stringField(values, "local_target_ref")),
	}
	if (endpoint.ConnectionID == "") == (endpoint.LocalTargetRef == "") {
		return contract.Endpoint{}, &contract.Fault{Code: "invalid_argument", Field: "connection_id"}
	}
	return endpoint, nil
}

func jobIDs(values map[string]any) ([]contract.JobID, *contract.Fault) {
	raw, _ := values["job_ids"].([]any)
	ids := make([]contract.JobID, 0, len(raw))
	for _, item := range raw {
		text, ok := item.(string)
		if !ok {
			return nil, &contract.Fault{Code: "invalid_argument", Field: "job_ids"}
		}
		ids = append(ids, contract.JobID(text))
	}
	if len(ids) == 0 {
		return nil, &contract.Fault{Code: "invalid_argument", Field: "job_ids"}
	}
	return ids, nil
}

func digestField(values map[string]any, key string) ([32]byte, *contract.Fault) {
	var digest [32]byte
	raw, err := hex.DecodeString(stringField(values, key))
	if err != nil || len(raw) != len(digest) {
		return digest, &contract.Fault{Code: "invalid_argument", Field: key}
	}
	copy(digest[:], raw)
	return digest, nil
}

func uploadChunk(values map[string]any) (contract.UploadChunk, *contract.Fault) {
	data, err := base64.StdEncoding.DecodeString(stringField(values, "data_base64"))
	if err != nil || len(data) == 0 {
		return contract.UploadChunk{}, &contract.Fault{Code: "invalid_argument", Field: "data_base64"}
	}
	return contract.UploadChunk{
		ID:     contract.UploadID(stringField(values, "upload_id")),
		Offset: intField(values, "offset"),
		Data:   data,
	}, nil
}

func stringField(values map[string]any, key string) string {
	text, _ := values[key].(string)
	return text
}

func intField(values map[string]any, key string) int64 {
	number, ok := values[key].(json.Number)
	if !ok {
		return 0
	}
	value, err := strconv.ParseInt(number.String(), 10, 64)
	if err != nil {
		return 0
	}
	return value
}

// decodeFault maps a strict argument error to a bounded invalid_argument fault
// while retaining the offending field when it is a plain identifier.
func decodeFault(err error) *contract.Fault {
	field := ""
	message := err.Error()
	if before, _, found := strings.Cut(message, ": "); found && before != "" && !strings.ContainsAny(before, " \t") {
		field = before
	}
	return &contract.Fault{Code: "invalid_argument", Field: field}
}

// facadeFault maps backend errors to the closed canonical set. Facades normally
// return typed faults; a plain error means the adapter cannot prove the effect
// outcome, which must never be reported as success or as a caller mistake.
func facadeFault(err error) *contract.Fault {
	if errors.Is(err, context.Canceled) {
		return &contract.Fault{Code: "cancelled"}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &contract.Fault{Code: "deadline_exceeded"}
	}
	var fault *contract.Fault
	if errors.As(err, &fault) {
		// A typed nil fault declares nothing; dereferencing it would turn a
		// bounded failure into a crash.
		if fault == nil || fault.Code == "" {
			return &contract.Fault{Code: "outcome_unknown"}
		}
		return fault
	}
	// A backend error that declares a bounded contract code, such as an
	// authorization denial shared by every facade, keeps that code. This is a
	// declaration, not an inference: errors without it stay outcome_unknown,
	// and a code outside the closed set degrades to invalid_argument when the
	// fault is serialized.
	var coded interface{ ErrorCode() contract.ErrorCode }
	if errors.As(err, &coded) {
		if code := coded.ErrorCode(); code != "" {
			return &contract.Fault{Code: code}
		}
		return &contract.Fault{Code: "outcome_unknown"}
	}
	return &contract.Fault{Code: "outcome_unknown"}
}
