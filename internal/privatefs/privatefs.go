// Package privatefs provides OS-private, generation-owned filesystem roots
// and same-volume atomic destination targets.
package privatefs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/4q4r/sallyport/internal/contract"
)

// Options describes one private root owned by the current process generation.
type Options struct {
	Directory  string
	Generation contract.Generation
	Purpose    string
}

var (
	errInvalidOptions = errors.New("invalid private filesystem options")
	errInvalidName    = errors.New("invalid private file name")
	errNotPrivate     = errors.New("path does not satisfy private ownership, mode or ACL policy")
	errNotRegular     = errors.New("not a regular file")
	errNotDirectory   = errors.New("not a directory")
	errSymlink        = errors.New("symbolic links and reparse points are not permitted")
	errIdentity       = errors.New("file identity changed")
	errNotOwned       = errors.New("file is not owned by this private root")
	errClosed         = errors.New("private root is closed")
	errExtendedACL    = errors.New("extended access control entries are not permitted")
	errCrossVolume    = errors.New("destination is not on the staging volume")
	errUnsupportedFS  = errors.New("filesystem does not support atomic replacement")
	errAlreadyTried   = errors.New("atomic replacement was already attempted")
	errUnknownOutcome = errors.New("atomic replacement outcome is unknown")
)

// Variables rather than direct calls keep the filesystem capability check and
// the single replacement primitive injectable for fault testing.
var (
	atomicFilesystemOK = defaultAtomicFilesystemOK
	commitReplace      = defaultCommitReplace

	// Creation is verified again after the ACL/mode is applied. The removal
	// hooks are injectable so a fault test can prove that a cleanup failure is
	// surfaced and that ownership is retained for Cleanup to retry.
	checkNewPrivateFile   = checkPrivateFileHandle
	removePrivateArtifact = func(root *os.Root, name string) error { return root.Remove(name) }
	removePrivateDir      = os.Remove

	// removeRootDir removes the directory Cleanup created. The ordering test
	// swaps it to observe the root handle state at that moment.
	removeRootDir = os.Remove
)

// pathError keeps operator paths and file names out of error strings while
// preserving errors.Is/errors.As for the underlying cause.
type pathError struct {
	op  string
	err error
}

func (e *pathError) Error() string {
	return "privatefs: " + e.op + ": " + errorText(e.err)
}

func (e *pathError) Unwrap() error { return e.err }

func fail(op string, err error) error {
	if err == nil {
		err = errors.New("operation failed")
	}
	return &pathError{op: op, err: err}
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	return fail(op, err)
}

// errorText strips path-bearing OS wrappers so a rejected operator or source
// path is never echoed into a diagnostic or error string.
func errorText(err error) string {
	for err != nil {
		switch e := err.(type) {
		case *os.PathError:
			err = e.Err
		case *os.LinkError:
			err = e.Err
		case *os.SyscallError:
			err = e.Err
		default:
			return err.Error()
		}
	}
	return "unknown error"
}

// Root is a private directory whose file descriptor identity is retained for
// the lifetime of the process generation.
type Root struct {
	dir     string
	info    os.FileInfo
	root    *os.Root
	created bool
	owned   map[string]struct{}
	mu      sync.Mutex
	closed  bool
}

// OpenRoot creates or adopts a private root. An existing directory must
// already satisfy the platform privacy policy; it is never silently repaired.
func OpenRoot(opts Options) (result *Root, err error) {
	if opts.Generation == "" || opts.Purpose == "" {
		return nil, fail("open_root", errInvalidOptions)
	}
	dir := filepath.Clean(opts.Directory)
	if err := validateAbsolutePath(dir); err != nil {
		return nil, fail("open_root", err)
	}
	if isFilesystemRoot(dir) {
		return nil, fail("open_root", errInvalidOptions)
	}

	created := false
	var createdInfo os.FileInfo
	defer func() {
		if err == nil || !created {
			return
		}
		if cleanupErr := removeCreatedDir(dir, createdInfo); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()
	fi, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, wrap("open_root", err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, wrap("open_root", err)
		}
		created = true
		createdInfo, err = os.Lstat(dir)
		if err != nil {
			return nil, wrap("open_root", err)
		}
		if err := applyPrivatePermissions(dir, true); err != nil {
			return nil, err
		}
		fi, err = os.Lstat(dir)
		if err != nil {
			return nil, wrap("open_root", err)
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fail("open_root", errSymlink)
	}
	if !fi.IsDir() {
		return nil, fail("open_root", errNotDirectory)
	}
	if err := checkPrivatePath(dir, fi, true); err != nil {
		return nil, err
	}
	handle, err := os.OpenRoot(dir)
	if err != nil {
		return nil, wrap("open_root", err)
	}
	opened, err := handle.Stat(".")
	if err != nil {
		return nil, errors.Join(wrap("open_root", err), wrap("open_root", handle.Close()))
	}
	if !os.SameFile(fi, opened) {
		return nil, errors.Join(fail("open_root", errIdentity), wrap("open_root", handle.Close()))
	}
	return &Root{
		dir:     dir,
		info:    fi,
		root:    handle,
		created: created,
		owned:   make(map[string]struct{}),
	}, nil
}

// Open returns an owned private file, creating it with owner-only permissions
// when absent. Existing files must already be private regular files.
func (r *Root) Open(name string) (*os.File, error) {
	if r == nil {
		return nil, fail("open", errClosed)
	}
	if err := validateName(name); err != nil {
		return nil, fail("open", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, fail("open", errClosed)
	}

	before, statErr := r.root.Lstat(name)
	if statErr == nil {
		if before.Mode()&os.ModeSymlink != 0 {
			return nil, fail("open", errSymlink)
		}
		if !before.Mode().IsRegular() {
			return nil, fail("open", errNotRegular)
		}
		f, err := r.root.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			return nil, wrap("open", err)
		}
		after, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, wrap("open", err)
		}
		if !os.SameFile(before, after) {
			_ = f.Close()
			return nil, fail("open", errIdentity)
		}
		if err := checkPrivateFileHandle(f); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	}
	if !errors.Is(statErr, fs.ErrNotExist) {
		return nil, wrap("open", statErr)
	}

	f, err := r.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, wrap("open", err)
	}
	if err := applyPrivateFile(f); err != nil {
		return nil, r.discardNewLocked(name, f, err)
	}
	if err := checkNewPrivateFile(f); err != nil {
		return nil, r.discardNewLocked(name, f, err)
	}
	r.owned[name] = struct{}{}
	return f, nil
}

// discardNewLocked closes and removes a file this call just created. If the
// removal fails, ownership is retained so Cleanup retries and the failure is
// returned rather than leaving an untracked artifact.
func (r *Root) discardNewLocked(name string, f *os.File, cause error) error {
	closeErr := f.Close()
	cleanupErr := removePrivateArtifact(r.root, name)
	switch {
	case cleanupErr == nil:
	case errors.Is(cleanupErr, fs.ErrNotExist):
		cleanupErr = nil
	default:
		r.owned[name] = struct{}{}
	}
	return errors.Join(cause, closeErr, cleanupErr)
}

// Remove removes a file created by this root. Operator files that were never
// created through Open or PrepareAtomic are rejected.
func (r *Root) Remove(name string) error {
	if r == nil {
		return fail("remove", errClosed)
	}
	if err := validateName(name); err != nil {
		return fail("remove", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return fail("remove", errClosed)
	}
	if _, ok := r.owned[name]; !ok {
		return fail("remove", errNotOwned)
	}
	return r.removeOwnedLocked(name)
}

// Cleanup removes every file still owned by this generation. Failures and
// cancellation stay visible. A cleanup that fails before the root handle is
// closed can be retried; a failure after the handle is closed is reported once,
// because every later Cleanup returns nil.
func (r *Root) Cleanup(ctx context.Context) error {
	if r == nil {
		return fail("cleanup", errClosed)
	}
	if err := ctx.Err(); err != nil {
		return fail("cleanup", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}

	names := make([]string, 0, len(r.owned))
	for name := range r.owned {
		names = append(names, name)
	}
	sort.Strings(names)

	var errs []error
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			errs = append(errs, fail("cleanup", err))
			break
		}
		if err := r.removeOwnedLocked(name); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) != 0 {
		return errors.Join(errs...)
	}

	// The root handle is closed before the created directory is removed:
	// Windows opens it without FILE_SHARE_DELETE, so removing a directory
	// that is still held fails with a sharing violation.
	if err := r.root.Close(); err != nil {
		errs = append(errs, wrap("cleanup", err))
	}
	if r.created {
		if fi, err := os.Lstat(r.dir); err == nil && os.SameFile(r.info, fi) {
			if err := removeRootDir(r.dir); err != nil &&
				!errors.Is(err, fs.ErrNotExist) &&
				!isDirectoryNotEmpty(err) {
				errs = append(errs, wrap("cleanup", err))
			}
		}
	}
	r.closed = true
	if len(errs) != 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (r *Root) removeOwned(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return fail("remove", errClosed)
	}
	if _, ok := r.owned[name]; !ok {
		return nil
	}
	return r.removeOwnedLocked(name)
}

func (r *Root) removeOwnedLocked(name string) error {
	fi, err := r.root.Lstat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			delete(r.owned, name)
			return nil
		}
		return wrap("remove", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fail("remove", errSymlink)
	}
	if !fi.Mode().IsRegular() {
		return fail("remove", errNotRegular)
	}
	if err := r.root.Remove(name); err != nil {
		return wrap("remove", err)
	}
	delete(r.owned, name)
	return nil
}

// createStage allocates one private stage file and records ownership.
func (r *Root) createStage() (*os.File, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, "", fail("prepare", errClosed)
	}
	for attempt := 0; attempt < 8; attempt++ {
		var raw [12]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, "", wrap("prepare", err)
		}
		name := "stage-" + hex.EncodeToString(raw[:]) + ".part"
		f, err := r.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", wrap("prepare", err)
		}
		if err := applyPrivateFile(f); err != nil {
			return nil, "", r.discardNewLocked(name, f, err)
		}
		if err := checkNewPrivateFile(f); err != nil {
			return nil, "", r.discardNewLocked(name, f, err)
		}
		r.owned[name] = struct{}{}
		return f, name, nil
	}
	return nil, "", fail("prepare", errors.New("could not allocate a unique stage"))
}

// removeCreatedDir removes a directory this OpenRoot call created. It refuses
// to remove a path whose identity no longer matches the just-created inode and
// reports that refusal so the caller knows cleanup could not be completed.
func removeCreatedDir(dir string, created os.FileInfo) error {
	current, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return wrap("open_root", err)
	}
	if created == nil {
		return fail("open_root", errors.New("created directory identity was not captured"))
	}
	if !current.IsDir() || !os.SameFile(created, current) {
		return fail("open_root", errIdentity)
	}
	if err := removePrivateDir(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return wrap("open_root", err)
	}
	return nil
}

func (r *Root) forgetOwned(name string) {
	r.mu.Lock()
	delete(r.owned, name)
	r.mu.Unlock()
}

func validateAbsolutePath(path string) error {
	if path == "" || strings.ContainsRune(path, 0) || !filepath.IsAbs(path) {
		return errInvalidOptions
	}
	return nil
}

func validateName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) {
		return errInvalidName
	}
	if filepath.IsAbs(name) {
		return errInvalidName
	}
	clean := filepath.Clean(name)
	if clean != name || clean == "." || clean == ".." {
		return errInvalidName
	}
	if strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errInvalidName
	}
	return nil
}

func isFilesystemRoot(path string) bool {
	return filepath.Dir(path) == path
}

func pathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if filepath.IsAbs(rel) || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
