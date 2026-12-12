// Package access evaluates the immutable configured authorization policy. It
// performs no file, credential, DNS, dial or transport I/O: callers must
// authorize here before any such effect.
package access

import (
	"fmt"

	"github.com/4q4r/sallyport/internal/contract"
)

// Error is a bounded authorization failure. Messages never include secret
// material, payload content or unbounded caller input.
type Error struct {
	Code    contract.ErrorCode
	Message string
}

func (e *Error) Error() string {
	if e.Message == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Message
}

// ErrorCode exposes the bounded contract code without binding the MCP boundary
// to this package's concrete error type. A nil error declares nothing, so the
// boundary keeps its fail-closed outcome instead of dereferencing it.
func (e *Error) ErrorCode() contract.ErrorCode {
	if e == nil {
		return ""
	}
	return e.Code
}

func newError(code contract.ErrorCode, message string) error {
	return &Error{Code: code, Message: message}
}

func notFound() error {
	// Foreign and unknown handles intentionally share one bounded surface.
	return newError(contract.ErrorCode("not_found"), "not found")
}

func invalidArgument(message string) error {
	return newError(contract.ErrorCode("invalid_argument"), message)
}

func credentialNotAuthorized() error {
	return newError(contract.ErrorCode("credential_not_authorized"), "credential not authorized")
}

func fmtErrorf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
