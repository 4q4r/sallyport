// Package mcpserver exposes the backend facades as one typed MCP tool
// registry. It owns protocol identity, result serialization, receipt gates and
// progress. Transports, OAuth and HTTP policy belong to W10.
package mcpserver

import (
	"context"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// SSH is the consumer-owned facade the MCP adapter calls. No SSH backend type
// crosses this boundary; the root wires the concrete manager in internal/app.
type SSH interface {
	Connect(context.Context, contract.Call, contract.TargetSelection) (contract.ConnectionInfo, error)
	Reconnect(context.Context, contract.Call, contract.ConnectionID) (contract.ConnectionInfo, error)
	CloseConnection(context.Context, contract.Call, contract.ConnectionID) (contract.ConnectionInfo, error)
	Connections(context.Context, contract.Owner, contract.ListQuery) (contract.ConnectionPage, error)
	Execute(context.Context, contract.Call, toolargs.SSHExecute) (contract.JobInfo, error)
	JobStatus(context.Context, contract.Owner, contract.JobID) (contract.JobInfo, error)
	Jobs(context.Context, contract.Owner, contract.ConnectionID, contract.ListQuery) (contract.JobPage, error)
	CancelJob(context.Context, contract.Call, contract.JobID) (contract.CancelReceipt, error)
	Resume(context.Context, contract.Call, contract.ConnectionID, []contract.JobID) (contract.ResumeReceipt, error)
}

// CommandUploads is the SSH Manager's staged-command port. The manager derives
// the private connection binding; the adapter cannot construct one.
type CommandUploads interface {
	BeginCommandUpload(context.Context, contract.Call, contract.ConnectionID, int64, [32]byte) (contract.UploadInfo, error)
	CommandUploadChunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error)
	CommitCommandUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	AbortCommandUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	CommandUploadStatus(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error)
}

// RDP is the consumer-owned RDP service facade.
type RDP interface {
	Connect(context.Context, contract.Call, contract.TargetID) (contract.ConnectionInfo, error)
	CloseConnection(context.Context, contract.Call, contract.ConnectionID) (contract.ConnectionInfo, error)
	Connections(context.Context, contract.Owner, contract.ListQuery) (contract.ConnectionPage, error)
	OpenLocalTarget(context.Context, contract.Call, contract.TargetID) (contract.LocalTargetInfo, error)
	Invoke(context.Context, contract.Call, toolargs.RDPRequest) (contract.RDPReply, error)
	OperationStatus(context.Context, contract.Owner, contract.OperationID) (contract.OperationInfo, error)
	Operations(context.Context, contract.Owner, contract.ListQuery) (contract.OperationPage, error)
	CancelOperation(context.Context, contract.Call, contract.OperationID) (contract.CancelReceipt, error)
	TaskStatus(context.Context, contract.Owner, contract.TaskQuery) (contract.TaskPage, error)
	RunningTasks(context.Context, contract.Owner, contract.Endpoint, contract.ListQuery) (contract.TaskPage, error)
	CancelTask(context.Context, contract.Call, contract.TaskID) (contract.CancelReceipt, error)
	BeginUpload(context.Context, contract.Call, contract.Endpoint, string, int64, [32]byte) (contract.UploadInfo, error)
	UploadChunk(context.Context, contract.Call, contract.UploadChunk) (contract.ChunkReceipt, error)
	CommitUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	AbortUpload(context.Context, contract.Call, contract.UploadID) (contract.UploadInfo, error)
	UploadStatus(context.Context, contract.Owner, contract.UploadID) (contract.UploadInfo, error)
}

// Results is the output spool facade used by the page-reading tools.
type Results interface {
	Read(context.Context, contract.Call, contract.PageRequest) (contract.Page, error)
	Status(context.Context, contract.Owner, contract.ResultRef) (contract.ResultInfo, error)
}

// Targets is the authorized target discovery facade.
type Targets interface {
	Targets(context.Context, contract.Owner, contract.ListQuery) (contract.TargetPage, error)
}

// Principal is a verified request identity. W10 populates it from OAuth
// middleware; W9 only defines the port and never consumes client-supplied
// identity from _meta or session labels.
type Principal struct {
	ID      contract.PrincipalID
	Issuer  string
	Subject string
	Scopes  []string
}

// TokenVerifier verifies one bearer token. W10 owns the OAuth implementation.
type TokenVerifier interface {
	Verify(context.Context, string) (Principal, error)
}
