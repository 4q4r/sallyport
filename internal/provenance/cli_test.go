package provenance

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Main(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestMainShowsUsage(t *testing.T) {
	code, stdout, stderr := runCLI()
	if code != ExitOK {
		t.Fatalf("no-argument exit code = %d, want 0", code)
	}
	for _, want := range []string{"Commands:", "verify", "refresh", "add", "Exit codes"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("root usage is missing %q:\n%s", want, stdout)
		}
	}
	if stderr != "" {
		t.Fatalf("no-argument stderr = %q", stderr)
	}

	code, stdout, _ = runCLI("help", "verify")
	if code != ExitOK {
		t.Fatalf("help verify exit code = %d", code)
	}
	for _, want := range []string{"--source", "REPO=DIR", "provenance verify"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("verify help is missing %q:\n%s", want, stdout)
		}
	}
}

func TestMainUnknownCommand(t *testing.T) {
	code, _, stderr := runCLI("explain")
	if code != ExitUsage {
		t.Fatalf("unknown command exit code = %d, want %d", code, ExitUsage)
	}
	if !strings.Contains(stderr, `unknown command "explain"`) {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestCLIParseErrors(t *testing.T) {
	root, _ := newTestRepo(t)
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown verify flag", args: []string{"verify", "--bogus"}},
		{name: "verify unexpected argument", args: []string{"verify", "--root", root, "extra"}},
		{name: "address without equals", args: []string{"verify", "--root", root, "--source", "win-rdp-mcp"}},
		{name: "refresh missing date", args: []string{"refresh", "--root", root, "--note", "x"}},
		{name: "refresh missing note", args: []string{"refresh", "--root", root, "--date", "2026-12-10"}},
		{name: "refresh malformed date", args: []string{"refresh", "--root", root, "--date", "2026-1-1", "--note", "x"}},
		{name: "add missing path", args: []string{"add", "--root", root, "--classification", "new", "--reason", "x"}},
		{name: "add missing classification", args: []string{"add", "--root", root, "--path", "a.txt", "--reason", "x"}},
		{name: "add unknown classification", args: []string{"add", "--root", root, "--path", "a.txt", "--classification", "copied", "--reason", "x"}},
		{name: "add new with source", args: []string{"add", "--root", root, "--path", "a.txt", "--classification", "new", "--reason", "x", "--source-path", "a.txt"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI(tt.args...)
			if code != ExitUsage {
				t.Fatalf("exit code = %d, want %d (stderr %q)", code, ExitUsage, stderr)
			}
			if !strings.Contains(stderr, "provenance") {
				t.Fatalf("stderr = %q", stderr)
			}
		})
	}
}

func TestCLIVerify(t *testing.T) {
	root, _ := newTestRepo(t)
	code, stdout, stderr := runCLI("verify", "--root", root)
	if code != ExitOK {
		t.Fatalf("verify exit code = %d (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "tracked=6 records=6") || !strings.Contains(stdout, "PASS") {
		t.Fatalf("verify stdout = %q", stdout)
	}

	writeTestFile(t, root, "a.txt", "changed\n")
	code, stdout, stderr = runCLI("verify", "--root", root)
	if code != ExitFailure {
		t.Fatalf("verify exit code = %d, want %d", code, ExitFailure)
	}
	if !strings.Contains(stdout, "FAIL") || !strings.Contains(stderr, "destination_hash_mismatch") {
		t.Fatalf("stdout = %q stderr = %q", stdout, stderr)
	}
}

func TestCLIVerifyJSON(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "a.txt", "changed\n")
	code, stdout, stderr := runCLI("verify", "--root", root, "--json")
	if code != ExitFailure {
		t.Fatalf("verify --json exit code = %d (stderr %q)", code, stderr)
	}
	var report Report
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("verify --json emitted invalid JSON: %v\n%s", err, stdout)
	}
	if report.Pass {
		t.Fatal("JSON report claims pass after a change")
	}
	if len(report.Failures) == 0 || !hasFailure(report.Failures, "destination_hash_mismatch") {
		t.Fatalf("JSON failures = %v", report.Failures)
	}
	if strings.Contains(stdout, "\x1b[") {
		t.Fatal("JSON output contains ANSI escapes")
	}
}

func TestCLIVerifyMissingManifest(t *testing.T) {
	root := t.TempDir()
	code, stdout, _ := runCLI("verify", "--root", root, "--json")
	if code != ExitFailure {
		t.Fatalf("exit code = %d, want %d", code, ExitFailure)
	}
	var report Report
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout)
	}
	if !hasFailure(report.Failures, "manifest_load") {
		t.Fatalf("failures = %v", failureCodes(report.Failures))
	}
}

func TestCLIRefresh(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "a.txt", "changed\n")
	code, stdout, stderr := runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "CLI refresh")
	if code != ExitOK {
		t.Fatalf("refresh exit code = %d (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "refreshed 1 record(s)") || !strings.Contains(stdout, "re-verified: PASS") {
		t.Fatalf("refresh stdout = %q", stdout)
	}
	first, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "CLI refresh")
	if code != ExitOK {
		t.Fatalf("second refresh exit code = %d", code)
	}
	if !strings.Contains(stdout, "nothing to refresh") {
		t.Fatalf("second refresh stdout = %q", stdout)
	}
	second, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("second CLI refresh rewrote the manifest")
	}
}

func TestCLIRefreshRefusesInvalidProspectiveManifest(t *testing.T) {
	root, _ := newRefreshRepoWithRecord(t, ClassImportedVerbatim, "package x\n")
	before, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", "package x // drifted\n")

	code, stdout, stderr := runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "drifted verbatim file", "--dry-run", "--json")
	if code != ExitFailure {
		t.Fatalf("dry-run exit code = %d, want %d (stderr %q)", code, ExitFailure, stderr)
	}
	var result RefreshResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("refresh --json emitted invalid JSON: %v\n%s", err, stdout)
	}
	if result.Saved || !result.DryRun {
		t.Fatalf("saved=%v dryRun=%v, want saved=false dryRun=true", result.Saved, result.DryRun)
	}
	if !hasFailure(result.Failures, "verbatim_hashes_differ") {
		t.Fatalf("failures = %v, want verbatim_hashes_differ", failureCodes(result.Failures))
	}

	code, stdout, stderr = runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "drifted verbatim file")
	if code != ExitFailure {
		t.Fatalf("refresh exit code = %d, want %d", code, ExitFailure)
	}
	if !strings.Contains(stderr, "refusing to save") || !strings.Contains(stderr, "verbatim_hashes_differ") {
		t.Fatalf("stderr = %q", stderr)
	}
	if strings.Contains(stdout, "saved provenance.json") {
		t.Fatalf("stdout claims a save: %q", stdout)
	}
	after, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("CLI refresh wrote the manifest despite a failing prospective validation")
	}
}

func TestCLIRefreshReportsInvalidManifestWhenNothingChanged(t *testing.T) {
	root, _ := newTestRepo(t)
	before, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	// NOTICE stays on disk and its hash matches, but it is no longer tracked,
	// so the path set and notice checks fail without any destination change.
	runGit(t, root, "rm", "--cached", "-q", "NOTICE")

	code, stdout, stderr := runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "no-op", "--dry-run", "--json")
	if code != ExitFailure {
		t.Fatalf("dry-run exit code = %d, want %d (stderr %q)", code, ExitFailure, stderr)
	}
	var result RefreshResult
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("refresh --json emitted invalid JSON: %v\n%s", err, stdout)
	}
	if result.Saved || !result.DryRun || len(result.Changed) != 0 {
		t.Fatalf("result = %+v, want saved=false dryRun=true with no changes", result)
	}
	for _, code := range []string{"record_missing_tracked_file", "notice_missing"} {
		if !hasFailure(result.Failures, code) {
			t.Fatalf("failures = %v, want %s", failureCodes(result.Failures), code)
		}
	}

	code, stdout, stderr = runCLI("refresh", "--root", root, "--date", "2026-12-10", "--note", "no-op")
	if code != ExitFailure {
		t.Fatalf("refresh exit code = %d, want %d", code, ExitFailure)
	}
	if strings.Contains(stdout, "manifest is in sync") {
		t.Fatalf("stdout claims the manifest is in sync: %q", stdout)
	}
	if strings.Count(stderr, "manifest fails verification") != 1 || !strings.Contains(stderr, "notice_missing") {
		t.Fatalf("stderr = %q", stderr)
	}
	after, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("CLI refresh wrote the manifest for a zero-change invalid repository")
	}
}

func TestCLIAdd(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "c.txt", "gamma\n")
	runGit(t, root, "add", "c.txt")
	code, stdout, stderr := runCLI("add", "--root", root, "--path", "c.txt", "--classification", "new", "--reason", "CLI add")
	if code != ExitOK {
		t.Fatalf("add exit code = %d (stderr %q)", code, stderr)
	}
	if !strings.Contains(stdout, "registered c.txt (new)") {
		t.Fatalf("add stdout = %q", stdout)
	}
	reloaded := mustLoad(t, root)
	findRecord(t, reloaded, "c.txt")
	if code, _, _ := runCLI("add", "--root", root, "--path", "c.txt", "--classification", "new", "--reason", "again"); code != ExitFailure {
		t.Fatalf("duplicate add exit code = %d, want %d", code, ExitFailure)
	}
}
