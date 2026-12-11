package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// PathError reports an unsafe or non-canonical relative path.
type PathError struct {
	Path   string
	Reason string
}

func (e *PathError) Error() string {
	return fmt.Sprintf("invalid relative path %q: %s", e.Path, e.Reason)
}

// ValidateRelativePath accepts only clean, relative, slash-separated paths.
// Absolute paths, parent traversal, empty segments and platform separators
// that would escape the tree are rejected before any file or git operation.
func ValidateRelativePath(p string) error {
	if p == "" {
		return &PathError{Path: p, Reason: "path is empty"}
	}
	if strings.ContainsRune(p, 0) {
		return &PathError{Path: p, Reason: "path contains a NUL byte"}
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return &PathError{Path: p, Reason: "path is absolute"}
	}
	if strings.ContainsRune(p, '\\') {
		return &PathError{Path: p, Reason: "path contains a backslash; repository paths use forward slashes"}
	}
	if path.Clean(p) != p {
		return &PathError{Path: p, Reason: "path is not clean (it contains '.', '..', repeated or trailing separators)"}
	}
	if p == "." || p == ".." {
		return &PathError{Path: p, Reason: "path does not name a file"}
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return &PathError{Path: p, Reason: "path contains an empty, '.' or '..' segment"}
		}
	}
	return nil
}

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ValidSHA256 reports whether value is a lowercase hexadecimal SHA-256 digest.
func ValidSHA256(value string) bool {
	return len(value) == 64 && isLowerHex(value)
}

// ValidGitObjectID reports whether value is a lowercase hexadecimal Git object
// name (SHA-1 or SHA-256 repository format).
func ValidGitObjectID(value string) bool {
	return (len(value) == 40 || len(value) == 64) && isLowerHex(value)
}

func isLowerHex(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// HashFile hashes the complete bytes of root/rel without following a symlink
// outside root. rel must already be a clean relative path; the root handle
// enforces containment even when a path component is a symlink.
func HashFile(rootDir, rel string) (string, error) {
	if err := ValidateRelativePath(rel); err != nil {
		return "", err
	}
	info, err := StatFile(rootDir, rel)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", fmt.Errorf("hash %s: path is a directory", rel)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return "", fmt.Errorf("open root %s: %w", rootDir, err)
	}
	defer func() {
		_ = root.Close()
	}()
	file, err := root.Open(rel)
	if err != nil {
		return "", fmt.Errorf("open %s under %s: %w", rel, rootDir, err)
	}
	defer func() {
		_ = file.Close()
	}()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", fmt.Errorf("hash %s: %w", rel, err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// StatFile stats root/rel through an os.Root handle so symlinks cannot escape
// the root directory. The returned info describes the symlink target.
func StatFile(rootDir, rel string) (os.FileInfo, error) {
	if err := ValidateRelativePath(rel); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open root %s: %w", rootDir, err)
	}
	defer func() {
		_ = root.Close()
	}()
	file, err := root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("open %s under %s: %w", rel, rootDir, err)
	}
	defer func() {
		_ = file.Close()
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s under %s: %w", rel, rootDir, err)
	}
	return info, nil
}
