package app

import (
	"context"
	"net"

	"github.com/4q4r/sallyport/internal/access"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/credential"
	"github.com/4q4r/sallyport/internal/input"
	"github.com/4q4r/sallyport/internal/mcpserver"
	"github.com/4q4r/sallyport/internal/output"
	"github.com/4q4r/sallyport/internal/privatefs"
	"github.com/4q4r/sallyport/internal/rdp"
	"github.com/4q4r/sallyport/internal/ssh"
)

// The composition root must prove every producer/consumer pair at compile
// time. These assertions are the wiring contract: a producer signature change
// breaks the build here instead of surfacing as a runtime fault.
var (
	_ mcpserver.SSH            = (*ssh.Manager)(nil)
	_ mcpserver.CommandUploads = (*ssh.Manager)(nil)
	_ mcpserver.RDP            = (*rdp.Service)(nil)
	_ mcpserver.Results        = (*output.Store)(nil)
	_ mcpserver.Targets        = (*access.Policy)(nil)

	_ ssh.Authorizer    = (*access.Policy)(nil)
	_ rdp.Authorizer    = (*access.Policy)(nil)
	_ output.Authorizer = (*access.Policy)(nil)
	_ input.Authorizer  = (*access.Policy)(nil)

	_ ssh.Outputs = sshOutputs{}
	_ rdp.Outputs = rdpOutputs{}
	_ ssh.Inputs  = sshInputs{}

	_ ssh.OutputWriter = (*output.Writer)(nil)
	_ rdp.OutputWriter = (*output.Writer)(nil)

	_ ssh.CommandLease   = (*input.Claim)(nil)
	_ input.AtomicFile   = (*privatefs.AtomicTarget)(nil)
	_ rdp.UploadReceiver = (*input.Store)(nil)
	_ ssh.Credentials    = sshCredentials{}
	_ rdp.Credentials    = rdpCredentials{}
	_ ssh.Resolver       = (*net.Resolver)(nil)
	_ rdp.Resolver       = (*net.Resolver)(nil)
	_ ssh.Dialer         = (*net.Dialer)(nil)
	_ rdp.Dialer         = (*net.Dialer)(nil)
)

// sshOutputs adapts the shared spool to the SSH consumer port. The concrete
// *output.Writer already satisfies both producer interfaces; only the return
// type differs, so each consumer gets an explicit bridge.
type sshOutputs struct{ store *output.Store }

func (o sshOutputs) Prepare(ctx context.Context, binding contract.Binding, blocks []contract.BlockSpec) (ssh.OutputWriter, error) {
	return o.store.Prepare(ctx, binding, blocks)
}

// rdpOutputs is the RDP counterpart; its writer additionally declares blocks.
type rdpOutputs struct{ store *output.Store }

func (o rdpOutputs) Prepare(ctx context.Context, binding contract.Binding, blocks []contract.BlockSpec) (rdp.OutputWriter, error) {
	return o.store.Prepare(ctx, binding, blocks)
}

// sshInputs adapts the bounded input store to the SSH consumer port. The
// manager authorizes and validates before calling these methods; the call
// value is deliberately not forwarded because the store keeps its own binding
// and never publishes a direct command claim.
type sshInputs struct{ store *input.Store }

func (i sshInputs) StageDirect(ctx context.Context, _ contract.Call, binding contract.Binding, data []byte) (ssh.CommandLease, error) {
	return i.store.PrepareDirectCommand(ctx, binding, data)
}

func (i sshInputs) ClaimCommand(ctx context.Context, call contract.Call, id contract.UploadID, binding contract.Binding) (ssh.CommandLease, error) {
	return i.store.ClaimCommand(ctx, call, id, binding)
}

func (i sshInputs) Begin(ctx context.Context, call contract.Call, req contract.UploadBegin) (contract.UploadInfo, error) {
	return i.store.Begin(ctx, call, req)
}

func (i sshInputs) Chunk(ctx context.Context, call contract.Call, req contract.UploadChunk) (contract.ChunkReceipt, error) {
	return i.store.Chunk(ctx, call, req)
}

func (i sshInputs) Commit(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Commit(ctx, call, id)
}

func (i sshInputs) Abort(ctx context.Context, call contract.Call, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Abort(ctx, call, id)
}

func (i sshInputs) Status(ctx context.Context, owner contract.Owner, id contract.UploadID) (contract.UploadInfo, error) {
	return i.store.Status(ctx, owner, id)
}

// sshCredentials and rdpCredentials are the exact return-type bridges over the
// one credential store. They cannot be a single adapter because Acquire
// returns each consumer's own lease interface.
type sshCredentials struct{ store *credential.Store }

func (c sshCredentials) Acquire(ctx context.Context, source contract.CredentialSource) (ssh.SecretLease, error) {
	return c.store.Acquire(ctx, source)
}

type rdpCredentials struct{ store *credential.Store }

func (c rdpCredentials) Acquire(ctx context.Context, source contract.CredentialSource) (rdp.SecretLease, error) {
	return c.store.Acquire(ctx, source)
}

// atomicPreparer binds the input root to the consumer's atomic-stage port.
func atomicPreparer(root *privatefs.Root) func(context.Context, string, []string, int64) (input.AtomicFile, error) {
	return func(ctx context.Context, destination string, allowedRoots []string, size int64) (input.AtomicFile, error) {
		return privatefs.PrepareAtomic(ctx, root, destination, allowedRoots, size)
	}
}
