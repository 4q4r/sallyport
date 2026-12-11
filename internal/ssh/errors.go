package ssh

import (
	"context"
	"errors"

	"github.com/4q4r/sallyport/internal/contract"
)

// errInvalidLimits is returned by NewManager for an unusable limit set. It is
// a construction error, not a public fault.
var errInvalidLimits = errors.New("ssh: limits must be positive and ordered")

// fault builds a bounded public fault. Codes outside the contract whitelist
// are replaced by invalid_argument during serialization, so every call site
// uses a whitelisted code.
func fault(code contract.ErrorCode) *contract.Fault {
	return &contract.Fault{Code: code}
}

func faultField(code contract.ErrorCode, field string) *contract.Fault {
	return &contract.Fault{Code: code, Field: field}
}

func faultReference(code contract.ErrorCode, reference string) *contract.Fault {
	return &contract.Fault{Code: code, Reference: reference}
}

// contextFault maps a cancelled/deadline context to the public code.
func contextFault(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fault("deadline_exceeded")
	}
	return fault("cancelled")
}

// asFault extracts a bounded fault from an error produced by an injected
// port. Unknown errors become the supplied fallback code so internal error
// text (paths, credential bytes) can never leak through the MCP surface.
func asFault(err error, fallback contract.ErrorCode) *contract.Fault {
	if err == nil {
		return nil
	}
	var f *contract.Fault
	if errors.As(err, &f) {
		if f.Code == "" {
			return fault(fallback)
		}
		return &contract.Fault{Code: f.Code, Field: f.Field, Reference: f.Reference}
	}
	return fault(fallback)
}

// applyGate validates the closed receipt kind/type pair and then invokes the
// caller's effect gate. A nil gate never authorizes an effect.
func applyGate(call contract.Call, kind contract.ReceiptKind, candidate any) error {
	if call.BeforeEffect == nil {
		return fault("response_budget")
	}
	if !receiptTypeMatches(kind, candidate) {
		return fault("response_budget")
	}
	if err := call.BeforeEffect(kind, candidate); err != nil {
		return asFault(err, "response_budget")
	}
	return nil
}

func receiptTypeMatches(kind contract.ReceiptKind, candidate any) bool {
	switch kind {
	case "connection":
		_, ok := candidate.(contract.ConnectionInfo)
		return ok
	case "job":
		_, ok := candidate.(contract.JobInfo)
		return ok
	case "resume":
		_, ok := candidate.(contract.ResumeReceipt)
		return ok
	case "cancel":
		_, ok := candidate.(contract.CancelReceipt)
		return ok
	case "upload_begin", "upload_commit", "upload_abort":
		_, ok := candidate.(contract.UploadInfo)
		return ok
	case "upload_chunk":
		_, ok := candidate.(contract.ChunkReceipt)
		return ok
	}
	return false
}
