package provenance

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// Git runs Git subprocesses. Tests inject a fake implementation or point the
// real implementation at a temporary repository.
type Git interface {
	Output(ctx context.Context, dir string, args ...string) ([]byte, error)
}

// GitError reports a failed Git invocation with its captured stderr.
type GitError struct {
	Args   []string
	Err    error
	Stderr string
}

func (e *GitError) Error() string {
	message := fmt.Sprintf("git %s: %v", strings.Join(e.Args, " "), e.Err)
	if stderr := strings.TrimSpace(e.Stderr); stderr != "" {
		message += ": " + stderr
	}
	return message
}

// Unwrap exposes the underlying process error.
func (e *GitError) Unwrap() error {
	return e.Err
}

// ExecGit runs the installed git executable.
type ExecGit struct{}

// Output implements Git.
func (ExecGit) Output(ctx context.Context, dir string, args ...string) ([]byte, error) {
	commandArgs := append([]string{"-C", dir}, args...)
	cmd := exec.CommandContext(ctx, "git", commandArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, &GitError{Args: commandArgs, Err: err, Stderr: stderr.String()}
	}
	return stdout.Bytes(), nil
}

// TrackedFiles returns the repository-relative tracked paths, sorted.
func TrackedFiles(ctx context.Context, git Git, root string) ([]string, error) {
	out, err := git.Output(ctx, root, "ls-files", "-z")
	if err != nil {
		return nil, fmt.Errorf("list tracked files in %s: %w", root, err)
	}
	parts := strings.Split(string(out), "\x00")
	files := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			files = append(files, part)
		}
	}
	sort.Strings(files)
	return files, nil
}

// ShowFile returns the bytes of path at commit in the checkout at dir.
func ShowFile(ctx context.Context, git Git, dir, commit, filePath string) ([]byte, error) {
	if !ValidGitObjectID(commit) {
		return nil, fmt.Errorf("invalid commit id %q", commit)
	}
	if err := ValidateRelativePath(filePath); err != nil {
		return nil, err
	}
	out, err := git.Output(ctx, dir, "show", commit+":"+filePath)
	if err != nil {
		return nil, fmt.Errorf("read %s at %s from %s: %w", filePath, commit, dir, err)
	}
	return out, nil
}

// BlobID returns the Git object id for path at commit in the checkout at dir.
func BlobID(ctx context.Context, git Git, dir, commit, filePath string) (string, error) {
	if !ValidGitObjectID(commit) {
		return "", fmt.Errorf("invalid commit id %q", commit)
	}
	if err := ValidateRelativePath(filePath); err != nil {
		return "", err
	}
	out, err := git.Output(ctx, dir, "rev-parse", commit+":"+filePath)
	if err != nil {
		return "", fmt.Errorf("resolve blob for %s at %s in %s: %w", filePath, commit, dir, err)
	}
	blob := strings.TrimSpace(string(out))
	if !ValidGitObjectID(blob) {
		return "", fmt.Errorf("resolve blob for %s at %s in %s: unexpected object id %q", filePath, commit, dir, blob)
	}
	return blob, nil
}

// VerifyCommit checks that commit resolves to a commit object in the checkout
// at dir. This distinguishes a present pinned object from a checkout whose
// history does not contain it.
func VerifyCommit(ctx context.Context, git Git, dir, commit string) error {
	if !ValidGitObjectID(commit) {
		return fmt.Errorf("invalid commit id %q", commit)
	}
	if _, err := git.Output(ctx, dir, "rev-parse", "--verify", commit+"^{commit}"); err != nil {
		return fmt.Errorf("commit %s is not available in %s: %w", commit, dir, err)
	}
	return nil
}
