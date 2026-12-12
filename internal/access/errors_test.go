package access

import (
	"errors"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

// TestErrorExposesItsBoundedContractCode pins the declaration the MCP boundary
// relies on: an authorization denial carries its closed contract code, so a
// zero-effect decision is never reported as outcome_unknown.
func TestErrorExposesItsBoundedContractCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code contract.ErrorCode
	}{
		{"not_found", notFound(), "not_found"},
		{"invalid_argument", invalidArgument("timeout_seconds must be positive"), "invalid_argument"},
		{"credential_not_authorized", credentialNotAuthorized(), "credential_not_authorized"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var coded interface{ ErrorCode() contract.ErrorCode }
			if !errors.As(tc.err, &coded) {
				t.Fatalf("%T does not declare a contract code", tc.err)
			}
			if got := coded.ErrorCode(); got != tc.code {
				t.Fatalf("ErrorCode() = %q, want %q", got, tc.code)
			}
			var accessErr *Error
			if !errors.As(tc.err, &accessErr) || accessErr.Code != tc.code {
				t.Fatalf("error %T does not remain a bounded access.Error for %q", tc.err, tc.code)
			}
		})
	}
}

// TestNilErrorDeclaresNoCode keeps the boundary's fail-closed default intact
// when an interface holds a nil *Error: the method must answer an empty code
// instead of dereferencing the receiver.
func TestNilErrorDeclaresNoCode(t *testing.T) {
	var nilError error = (*Error)(nil)
	var coded interface{ ErrorCode() contract.ErrorCode }
	if !errors.As(nilError, &coded) {
		t.Fatal("a typed nil *Error is not reachable through errors.As")
	}
	if got := coded.ErrorCode(); got != "" {
		t.Fatalf("ErrorCode() on a nil receiver = %q, want an empty code", got)
	}
}
