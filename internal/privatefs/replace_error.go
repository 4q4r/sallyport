package privatefs

import (
	"errors"
	"syscall"

	"github.com/4q4r/sallyport/internal/contract"
)

// Windows ReplaceFileW failure codes whose documented postconditions make the
// replacement outcome ambiguous. They are declared as syscall.Errno so the
// classifier and its table test compile and execute on every platform.
const (
	replaceErrUnableToRemoveReplaced   = syscall.Errno(1175)
	replaceErrUnableToMoveReplacement  = syscall.Errno(1176)
	replaceErrUnableToMoveReplacement2 = syscall.Errno(1177)
)

// classifyReplaceFailure maps a replacement failure to the only safe outcome.
// Microsoft documents that 1176, with no backup name, deletes the replaced
// destination while leaving the replacement under its original name; 1177
// leaves the replacement moved but with inherited attributes and the old file
// under another name. Both are ambiguous and must retain the stage as recovery
// evidence. 1175 and every other error leave both named files in place and are
// known failures.
func classifyReplaceFailure(err error) contract.CommitOutcome {
	if errors.Is(err, replaceErrUnableToMoveReplacement) ||
		errors.Is(err, replaceErrUnableToMoveReplacement2) {
		return outcomeUnknown
	}
	return outcomeFailed
}
