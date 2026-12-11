package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestFile writes rel under root, creating parent directories.
func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create parent directory for %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

// runGit runs git against dir and returns its trimmed combined output.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	command := exec.Command("git", append([]string{"-C", dir}, args...)...)
	command.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=provenance test",
		"GIT_AUTHOR_EMAIL=provenance@example.invalid",
		"GIT_COMMITTER_NAME=provenance test",
		"GIT_COMMITTER_EMAIL=provenance@example.invalid",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_NOSYSTEM=1",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s in %s: %v\n%s", strings.Join(args, " "), dir, err, output)
	}
	return strings.TrimSpace(string(output))
}

// newTestRepo creates a small but fully valid repository: tracked files with
// canonical records, the required notices, and the self record last.
func newTestRepo(t *testing.T) (string, *Manifest) {
	t.Helper()
	root := t.TempDir()
	for rel, content := range map[string]string{
		"LICENSE":               "license text\n",
		"NOTICE":                "notice text\n",
		"internal/grdp/LICENSE": "grdp license text\n",
		"a.txt":                 "alpha\n",
		"b.txt":                 "beta\n",
	} {
		writeTestFile(t, root, rel, content)
	}

	paths := []string{"LICENSE", "NOTICE", "a.txt", "b.txt", "internal/grdp/LICENSE"}
	m := &Manifest{
		SchemaVersion: SchemaVersion,
		ImportDate:    "2026-01-01",
		Scope:         "test repository",
		HashAlgorithm: HashAlgorithm,
		HashScope:     "destination files",
		Snapshots:     Snapshots{},
		Dependencies:  Dependencies{},
		NotImported:   NotImported{},
		QualityPass: QualityPass{
			Name: "test",
			Date: "2026-01-01",
		},
	}
	for _, path := range paths {
		hash, err := HashFile(root, path)
		if err != nil {
			t.Fatalf("hash %s: %v", path, err)
		}
		m.Files = append(m.Files, FileRecord{
			Path:              path,
			Classification:    ClassNew,
			Modifications:     []string{},
			Reason:            "test fixture file",
			DestinationSHA256: stringPointer(hash),
		})
	}
	m.Files = append(m.Files, FileRecord{
		Path:           SelfRecordPath,
		Classification: ClassNew,
		Modifications:  []string{},
		Reason:         "test fixture manifest",
	})
	if err := SaveRoot(root, m); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	runGit(t, root, "init", "-q")
	runGit(t, root, "add", "--all")
	return root, m
}

// newSourceRepo creates a git repository with one committed file and returns
// its directory and commit id.
func newSourceRepo(t *testing.T, rel, content string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, dir, rel, content)
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "add", "--all")
	runGit(t, dir, "commit", "-q", "-m", "initial")
	return dir, runGit(t, dir, "rev-parse", "HEAD")
}

func hasFailure(failures []Failure, code string) bool {
	for _, failure := range failures {
		if failure.Code == code {
			return true
		}
	}
	return false
}

// findRecord returns the manifest record for path.
func findRecord(t *testing.T, m *Manifest, path string) *FileRecord {
	t.Helper()
	for i := range m.Files {
		if m.Files[i].Path == path {
			return &m.Files[i]
		}
	}
	t.Fatalf("manifest has no record for %s", path)
	return nil
}

func failureCodes(failures []Failure) []string {
	codes := make([]string, 0, len(failures))
	for _, failure := range failures {
		codes = append(codes, failure.Code)
	}
	return codes
}
