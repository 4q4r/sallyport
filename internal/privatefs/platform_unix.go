//go:build !windows

package privatefs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/4q4r/sallyport/internal/contract"
)

func checkPrivatePath(path string, fi os.FileInfo, dir bool) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fail("private", errSymlink)
	}
	if dir && !fi.IsDir() {
		return fail("private", errNotDirectory)
	}
	if !dir && !fi.Mode().IsRegular() {
		return fail("private", errNotRegular)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("private", errNotPrivate)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("private", errNotPrivate)
	}
	want := os.FileMode(0o600)
	if dir {
		want = 0o700
	}
	if fi.Mode().Perm() != want {
		return fail("private", errNotPrivate)
	}
	return checkNoExtendedACL(path)
}

func checkPrivateFileHandle(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return wrap("private", err)
	}
	if !fi.Mode().IsRegular() {
		return fail("private", errNotRegular)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fail("private", errNotPrivate)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return fail("private", errNotPrivate)
	}
	if fi.Mode().Perm() != 0o600 {
		return fail("private", errNotPrivate)
	}
	return checkNoExtendedACLHandle(f.Fd())
}

func applyPrivatePermissions(path string, dir bool) error {
	mode := os.FileMode(0o600)
	if dir {
		mode = 0o700
	}
	if err := os.Chmod(path, mode); err != nil {
		return wrap("private", err)
	}
	return nil
}

func applyPrivateFile(f *os.File) error {
	if err := f.Chmod(0o600); err != nil {
		return wrap("private", err)
	}
	return nil
}

func chmodStage(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return wrap("commit", err)
	}
	return nil
}

func sameVolume(stageDir, destinationDir string) error {
	a, err := os.Stat(stageDir)
	if err != nil {
		return wrap("prepare", err)
	}
	b, err := os.Stat(destinationDir)
	if err != nil {
		return wrap("prepare", err)
	}
	sa, ok := a.Sys().(*syscall.Stat_t)
	if !ok {
		return fail("prepare", errCrossVolume)
	}
	sb, ok := b.Sys().(*syscall.Stat_t)
	if !ok {
		return fail("prepare", errCrossVolume)
	}
	if sa.Dev != sb.Dev {
		return fail("prepare", errCrossVolume)
	}
	return nil
}

func defaultCommitReplace(stage, destination string, destExists bool) (contract.CommitOutcome, error) {
	if destExists {
		if err := os.Rename(stage, destination); err != nil {
			return outcomeFailed, wrap("commit", err)
		}
	} else {
		if err := renameNoReplace(stage, destination); err != nil {
			return outcomeFailed, wrap("commit", err)
		}
	}
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		return outcomeCommitted, wrap("commit", err)
	}
	return outcomeCommitted, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
			return nil
		}
		return err
	}
	return nil
}

func isDirectoryNotEmpty(err error) bool {
	return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
}
