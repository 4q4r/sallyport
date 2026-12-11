package privatefs

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"github.com/4q4r/sallyport/internal/contract"
)

func TestClassifyReplaceFailure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want contract.CommitOutcome
	}{
		{name: "1175 replaced file retained", err: syscall.Errno(1175), want: outcomeFailed},
		{name: "1176 replaced file deleted", err: syscall.Errno(1176), want: outcomeUnknown},
		{name: "1177 replacement moved", err: syscall.Errno(1177), want: outcomeUnknown},
		{name: "wrapped 1176", err: fmt.Errorf("ReplaceFileW: %w", syscall.Errno(1176)), want: outcomeUnknown},
		{name: "wrapped 1177", err: fmt.Errorf("ReplaceFileW: %w", syscall.Errno(1177)), want: outcomeUnknown},
		{name: "other error", err: errors.New("access denied"), want: outcomeFailed},
		{name: "nil error", err: nil, want: outcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := classifyReplaceFailure(tc.err); got != tc.want {
				t.Fatalf("classifyReplaceFailure(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
