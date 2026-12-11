package output

import (
	"context"
	"errors"

	"github.com/4q4r/sallyport/internal/contract"
)

// fault returns a bounded contract fault. The Fault serializer replaces the
// free-text message with its canonical safe message, so callers never receive
// raw underlying errors, payload bytes or injected filesystem paths.
func fault(code contract.ErrorCode) *contract.Fault {
	return &contract.Fault{Code: code}
}

func faultField(code contract.ErrorCode, field string) *contract.Fault {
	return &contract.Fault{Code: code, Field: field}
}

func faultRef(code contract.ErrorCode, ref contract.ResultRef) *contract.Fault {
	return &contract.Fault{Code: code, Reference: string(ref)}
}

func faultPage(code contract.ErrorCode, ref contract.ResultRef) *contract.Fault {
	return &contract.Fault{Code: code, Field: "cursor", Reference: string(ref)}
}

// contextFault maps cancellation without leaking the caller's error text.
func contextFault(ctx context.Context) *contract.Fault {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fault("deadline_exceeded")
	}
	return fault("cancelled")
}
