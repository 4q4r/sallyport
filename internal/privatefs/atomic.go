package privatefs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	outcomeNotAttempted = contract.CommitOutcome("not_attempted")
	outcomeCommitted    = contract.CommitOutcome("committed")
	outcomeFailed       = contract.CommitOutcome("failed")
	outcomeUnknown      = contract.CommitOutcome("unknown")
)

// probeRenameNoReplace is injectable so a platform-neutral test can simulate a
// kernel or filesystem without RENAME_NOREPLACE support.
var probeRenameNoReplace = platformProbeRenameNoReplace

// AtomicTarget is one instructed same-volume replacement. It owns a private
// stage file and the validated destination capability recorded at prepare time.
type AtomicTarget struct {
	root        *Root
	stageName   string
	stageInfo   os.FileInfo
	destination string
	destInfo    os.FileInfo
	destMode    os.FileMode
	destExists  bool
	size        int64

	file      *os.File
	mu        sync.Mutex
	attempted bool
	aborted   bool
	outcome   contract.CommitOutcome
}

// PrepareAtomic validates destination policy and filesystem capability without
// opening, creating or truncating the destination or its directories. It
// creates only the private stage in the supplied root.
func PrepareAtomic(ctx context.Context, root *Root, destination string, allowedRoots []string, size int64) (*AtomicTarget, error) {
	if err := ctx.Err(); err != nil {
		return nil, fail("prepare", err)
	}
	if root == nil || size < 0 || len(allowedRoots) == 0 {
		return nil, fail("prepare", errInvalidOptions)
	}
	dest := filepath.Clean(destination)
	if err := validateAbsolutePath(dest); err != nil {
		return nil, fail("prepare", err)
	}
	if isFilesystemRoot(dest) {
		return nil, fail("prepare", errInvalidOptions)
	}
	parent := filepath.Dir(dest)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, wrap("prepare", err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fail("prepare", errSymlink)
	}
	if !parentInfo.IsDir() {
		return nil, fail("prepare", errNotDirectory)
	}
	canonicalParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return nil, wrap("prepare", err)
	}
	allowed := false
	for _, candidate := range allowedRoots {
		if err := validateAbsolutePath(filepath.Clean(candidate)); err != nil {
			return nil, fail("prepare", errInvalidOptions)
		}
		rootInfo, err := os.Lstat(filepath.Clean(candidate))
		if err != nil {
			return nil, wrap("prepare", err)
		}
		if !rootInfo.IsDir() {
			return nil, fail("prepare", errNotDirectory)
		}
		canonicalRoot, err := filepath.EvalSymlinks(filepath.Clean(candidate))
		if err != nil {
			return nil, wrap("prepare", err)
		}
		if pathWithin(canonicalRoot, canonicalParent) {
			allowed = true
			break
		}
	}
	if !allowed {
		return nil, fail("prepare", errors.New("destination is outside the allowed roots"))
	}

	var destInfo os.FileInfo
	var destMode os.FileMode
	destExists := false
	info, err := os.Lstat(dest)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fail("prepare", errSymlink)
		}
		if !info.Mode().IsRegular() {
			return nil, fail("prepare", errNotRegular)
		}
		destInfo = info
		destMode = info.Mode().Perm()
		destExists = true
	case errors.Is(err, fs.ErrNotExist):
		// A new destination is permitted; it is created only by the commit.
	default:
		return nil, wrap("prepare", err)
	}

	if err := sameVolume(root.dir, parent); err != nil {
		return nil, err
	}
	if err := atomicFilesystemOK(parent); err != nil {
		return nil, fail("prepare", err)
	}
	if err := probeRenameNoReplace(root.dir); err != nil {
		return nil, err
	}

	file, stageName, err := root.createStage()
	if err != nil {
		return nil, err
	}
	stageInfo, err := file.Stat()
	if err != nil {
		return nil, errors.Join(wrap("prepare", err), file.Close(), root.removeOwned(stageName))
	}
	return &AtomicTarget{
		root:        root,
		stageName:   stageName,
		stageInfo:   stageInfo,
		destination: dest,
		destInfo:    destInfo,
		destMode:    destMode,
		destExists:  destExists,
		size:        size,
		file:        file,
	}, nil
}

// File returns the private stage file the caller writes before Commit.
func (t *AtomicTarget) File() *os.File {
	if t == nil {
		return nil
	}
	return t.file
}

// Commit performs at most one instructed replacement. A known failure leaves
// the previous destination byte-for-byte intact; an ambiguous result is
// reported as unknown and the stage is retained as recovery evidence.
func (t *AtomicTarget) Commit(ctx context.Context) (contract.CommitOutcome, error) {
	if t == nil {
		return outcomeNotAttempted, fail("commit", errClosed)
	}
	if err := ctx.Err(); err != nil {
		return outcomeNotAttempted, fail("commit", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.attempted {
		return t.outcome, fail("commit", errAlreadyTried)
	}
	if t.aborted {
		return outcomeNotAttempted, fail("commit", errAlreadyTried)
	}

	if err := t.closeStageLocked(); err != nil {
		cleanupErr := t.discardStageLocked()
		return outcomeFailed, errors.Join(err, cleanupErr)
	}
	if err := t.verifyStageLocked(); err != nil {
		cleanupErr := t.discardStageLocked()
		return outcomeFailed, errors.Join(err, cleanupErr)
	}

	if err := t.verifyDestinationLocked(); err != nil {
		cleanupErr := t.discardStageLocked()
		return outcomeFailed, errors.Join(err, cleanupErr)
	}
	if err := ctx.Err(); err != nil {
		return outcomeNotAttempted, fail("commit", err)
	}

	if t.destExists {
		if err := t.verifyStageLocked(); err != nil {
			cleanupErr := t.discardStageLocked()
			return outcomeFailed, errors.Join(err, cleanupErr)
		}
		if err := chmodStage(t.root.root, t.stageName, t.destMode); err != nil {
			cleanupErr := t.discardStageLocked()
			return outcomeFailed, errors.Join(err, cleanupErr)
		}
		if err := t.verifyStageLocked(); err != nil {
			cleanupErr := t.discardStageLocked()
			return outcomeFailed, errors.Join(err, cleanupErr)
		}
	}

	// The final rename resolves the root through its path, so re-establish both
	// that the root path still names the retained directory and that the stage
	// name still names the verified inode immediately before the effect.
	if err := t.verifyRootLocked(); err != nil {
		cleanupErr := t.discardStageLocked()
		return outcomeFailed, errors.Join(err, cleanupErr)
	}
	if err := t.verifyStageLocked(); err != nil {
		cleanupErr := t.discardStageLocked()
		return outcomeFailed, errors.Join(err, cleanupErr)
	}

	t.attempted = true
	outcome, replaceErr := commitReplace(filepath.Join(t.root.dir, t.stageName), t.destination, t.destExists)
	t.outcome = outcome
	switch outcome {
	case outcomeCommitted:
		t.root.forgetOwned(t.stageName)
		t.stageName = ""
		t.stageInfo = nil
		if replaceErr == nil {
			return outcomeCommitted, nil
		}
		return outcomeCommitted, replaceErr
	case outcomeFailed:
		cleanupErr := t.discardStageLocked()
		if replaceErr == nil {
			replaceErr = fail("commit", errors.New("replacement failed"))
		}
		return outcomeFailed, errors.Join(replaceErr, cleanupErr)
	default:
		if replaceErr == nil {
			replaceErr = fail("commit", errUnknownOutcome)
		}
		return outcomeUnknown, replaceErr
	}
}

// Abort releases the private stage before any replacement attempt. Once a
// replacement was attempted, Abort refuses: the commit outcome is terminal.
func (t *AtomicTarget) Abort(ctx context.Context) error {
	if t == nil {
		return fail("abort", errClosed)
	}
	if err := ctx.Err(); err != nil {
		return fail("abort", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.attempted {
		return fail("abort", errAlreadyTried)
	}
	if t.aborted {
		return nil
	}
	var errs []error
	if err := t.closeStageLocked(); err != nil {
		errs = append(errs, err)
	}
	if err := t.discardStageLocked(); err != nil {
		errs = append(errs, err)
	}
	t.aborted = true
	if len(errs) != 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (t *AtomicTarget) closeStageLocked() error {
	if t.file == nil {
		return nil
	}
	if err := t.file.Sync(); err != nil {
		_ = t.file.Close()
		t.file = nil
		return wrap("commit", err)
	}
	if err := t.file.Close(); err != nil {
		t.file = nil
		return wrap("commit", err)
	}
	t.file = nil
	return nil
}

func (t *AtomicTarget) verifyDestinationLocked() error {
	info, err := os.Lstat(t.destination)
	if t.destExists {
		if err != nil {
			return wrap("commit", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || !os.SameFile(t.destInfo, info) {
			return fail("commit", errIdentity)
		}
		return nil
	}
	if err == nil {
		return fail("commit", errors.New("destination appeared after preparation"))
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return wrap("commit", err)
	}
	return nil
}

func (t *AtomicTarget) verifyStageLocked() error {
	info, err := t.root.root.Lstat(t.stageName)
	if err != nil {
		return wrap("commit", err)
	}
	if !info.Mode().IsRegular() {
		return fail("commit", errNotRegular)
	}
	if info.Size() != t.size {
		return fail("commit", errors.New("staged size does not match the declared size"))
	}
	if t.stageInfo == nil || !os.SameFile(t.stageInfo, info) {
		return fail("commit", errIdentity)
	}
	return nil
}

// verifyRootLocked confirms the root path still resolves to the directory whose
// descriptor Root retains. Commit's final rename is path-based because os.Root
// exposes no directory descriptor and the destination lives outside the root.
func (t *AtomicTarget) verifyRootLocked() error {
	info, err := os.Lstat(t.root.dir)
	if err != nil {
		return wrap("commit", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || !os.SameFile(t.root.info, info) {
		return fail("commit", errIdentity)
	}
	return nil
}

func (t *AtomicTarget) discardStageLocked() error {
	if t.stageName == "" {
		return nil
	}
	if err := t.root.removeOwned(t.stageName); err != nil {
		return err
	}
	// Keep the stage name as a stable diagnostic identity; ownership is gone.
	t.stageInfo = nil
	return nil
}
