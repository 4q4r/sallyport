package provenance

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newRefreshRepoWithRecord creates a valid repository containing one imported
// record for x.go with the given class and destination content. The snapshot
// source contains "package x\n".
func newRefreshRepoWithRecord(t *testing.T, class Classification, content string) (root, sourceDir string) {
	t.Helper()
	sourceDir, commit := newSourceRepo(t, "internal/x.go", "package x\n")
	root, m := newTestRepo(t)
	m.Snapshots = Snapshots{"win-rdp-mcp": commit}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", content)
	runGit(t, root, "add", "x.go")
	if _, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:             root,
		Path:             "x.go",
		Classification:   class,
		Reason:           "refresh fixture imported record",
		SourceRepository: "win-rdp-mcp",
		SourceDir:        sourceDir,
		SourcePath:       "internal/x.go",
		SourceURL:        "https://example.invalid/win-rdp-mcp",
		LicenseBasis:     "MIT",
	}); err != nil {
		t.Fatalf("seed imported %s record: %v", class, err)
	}
	return root, sourceDir
}

func TestRefreshRefusesInvalidProspectiveManifest(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		name := "apply"
		if dryRun {
			name = "dry-run"
		}
		t.Run(name, func(t *testing.T) {
			root, _ := newRefreshRepoWithRecord(t, ClassImportedVerbatim, "package x\n")
			before, err := os.ReadFile(filepath.Join(root, ManifestFilename))
			if err != nil {
				t.Fatal(err)
			}
			// Drift the bytes of a record classified imported-verbatim. A
			// refresh would have to make the destination hash differ from the
			// source hash, which its own structure validation rejects.
			writeTestFile(t, root, "x.go", "package x // drifted\n")

			result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
				Root:   root,
				Date:   "2026-12-10",
				Note:   "drifted verbatim file",
				DryRun: dryRun,
			})
			if err != nil {
				t.Fatalf("refresh returned an error instead of a failure report: %v", err)
			}
			if result.Saved || result.SelfNoteAppended {
				t.Fatalf("saved=%v selfNoteAppended=%v, want both false", result.Saved, result.SelfNoteAppended)
			}
			if !hasFailure(result.Failures, "verbatim_hashes_differ") {
				t.Fatalf("failures = %v, want verbatim_hashes_differ", failureCodes(result.Failures))
			}
			after, err := os.ReadFile(filepath.Join(root, ManifestFilename))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("refresh wrote the manifest despite a failing prospective validation")
			}

			// The manifest on disk is unchanged, so it still fails only because
			// the file drifted - not because refresh replaced it with the
			// invalid prospective manifest that would block add and refresh.
			report := Verify(context.Background(), ExecGit{}, VerifyOptions{Root: root})
			if !hasFailure(report.Failures, "destination_hash_mismatch") {
				t.Fatalf("failures = %v, want destination_hash_mismatch", failureCodes(report.Failures))
			}
			if hasFailure(report.Failures, "verbatim_hashes_differ") {
				t.Fatal("refresh left the invalid prospective manifest on disk")
			}
		})
	}
}

func TestRefreshReportsFailuresWhenNothingChanged(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		name := "apply"
		if dryRun {
			name = "dry-run"
		}
		t.Run(name, func(t *testing.T) {
			root, _ := newTestRepo(t)
			before, err := os.ReadFile(filepath.Join(root, ManifestFilename))
			if err != nil {
				t.Fatal(err)
			}
			// Keep NOTICE on disk but stop tracking it: every destination hash
			// still matches, while the tracked path set and the required-notice
			// check fail. Refresh must report that instead of claiming the
			// manifest is in sync.
			runGit(t, root, "rm", "--cached", "-q", "NOTICE")

			result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
				Root:   root,
				Date:   "2026-12-10",
				Note:   "no-op with an invalid manifest",
				DryRun: dryRun,
			})
			if err != nil {
				t.Fatalf("refresh returned an error instead of a failure report: %v", err)
			}
			if len(result.Changed) != 0 || result.Saved || result.SelfNoteAppended {
				t.Fatalf("changed=%d saved=%v selfNoteAppended=%v, want a no-op report", len(result.Changed), result.Saved, result.SelfNoteAppended)
			}
			for _, code := range []string{"record_missing_tracked_file", "notice_missing"} {
				if !hasFailure(result.Failures, code) {
					t.Fatalf("failures = %v, want %s", failureCodes(result.Failures), code)
				}
			}
			after, err := os.ReadFile(filepath.Join(root, ManifestFilename))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("refresh wrote the manifest for a zero-change invalid repository")
			}
		})
	}
}

func TestRefreshWritesModifiedAndNewRecords(t *testing.T) {
	root, sourceDir := newRefreshRepoWithRecord(t, ClassImportedModified, "package x // local\n")
	writeTestFile(t, root, "x.go", "package x // local changed\n")
	writeTestFile(t, root, "a.txt", "alpha changed\n")

	result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "normal refresh after local changes",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if !result.Saved || !result.SelfNoteAppended {
		t.Fatalf("saved=%v selfNoteAppended=%v, want both true", result.Saved, result.SelfNoteAppended)
	}
	if len(result.Failures) != 0 {
		t.Fatalf("failures = %v", failureCodes(result.Failures))
	}
	if len(result.Changed) != 2 {
		t.Fatalf("changed = %+v, want a.txt and x.go", result.Changed)
	}
	report := Verify(context.Background(), ExecGit{}, VerifyOptions{
		Root:    root,
		Sources: map[string]string{"win-rdp-mcp": sourceDir},
	})
	if !report.Pass {
		t.Fatalf("refreshed repository failed verification: %v", failureCodes(report.Failures))
	}
}

func TestRefreshAppendsNoteAndRefreshesHash(t *testing.T) {
	root, _ := newTestRepo(t)
	before, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "a.txt", "alpha changed\n")

	result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "R5: refresh test",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(result.Changed) != 1 || result.Changed[0].Path != "a.txt" {
		t.Fatalf("changed = %+v, want only a.txt", result.Changed)
	}
	if !result.SelfNoteAppended || !result.Saved {
		t.Fatalf("selfNoteAppended=%v saved=%v, want both true", result.SelfNoteAppended, result.Saved)
	}
	if len(result.Failures) != 0 {
		t.Fatalf("post-refresh verification failed: %v", result.Failures)
	}

	reloaded, err := LoadRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Files) != 6 {
		t.Fatalf("refresh changed the record count to %d", len(reloaded.Files))
	}
	a := findRecord(t, reloaded, "a.txt")
	if len(a.Modifications) != 1 || a.Modifications[0] != "2026-12-10: R5: refresh test" {
		t.Fatalf("a.txt modifications = %v", a.Modifications)
	}
	fresh, err := HashFile(root, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if a.DestinationSHA256 == nil || *a.DestinationSHA256 != fresh {
		t.Fatalf("a.txt destination hash was not refreshed")
	}
	b := findRecord(t, reloaded, "b.txt")
	if len(b.Modifications) != 0 {
		t.Fatalf("untouched record b.txt gained modifications: %v", b.Modifications)
	}
	self := findRecord(t, reloaded, SelfRecordPath)
	if len(self.Modifications) != 1 || self.Modifications[0] != "2026-12-10: R5: refresh test" {
		t.Fatalf("self modifications = %v", self.Modifications)
	}
	if reloaded.Files[len(reloaded.Files)-1].Path != SelfRecordPath {
		t.Fatal("self record is not last after refresh")
	}

	canonical, err := MarshalCanonical(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonical, after) {
		t.Fatal("refresh wrote non-canonical bytes")
	}
	if bytes.Equal(before, after) {
		t.Fatal("refresh did not write the manifest")
	}

	report := Verify(context.Background(), ExecGit{}, VerifyOptions{Root: root})
	if !report.Pass {
		t.Fatalf("refresh left the repository unverifiable: %v", report.Failures)
	}
}

func TestRefreshIsIdempotent(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "a.txt", "alpha changed\n")
	options := RefreshOptions{Root: root, Date: "2026-12-10", Note: "idempotency"}
	if _, err := Refresh(context.Background(), ExecGit{}, options); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	first, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Refresh(context.Background(), ExecGit{}, options)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if len(result.Changed) != 0 || result.Saved || result.SelfNoteAppended {
		t.Fatalf("second refresh was not a no-op: %+v", result)
	}
	second, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("second refresh rewrote the manifest")
	}
	reloaded, err := LoadRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(findRecord(t, reloaded, "a.txt").Modifications); got != 1 {
		t.Fatalf("a.txt has %d notes after two identical refreshes, want 1", got)
	}
}

func TestRefreshPreservesHistoricalNotes(t *testing.T) {
	root, m := newTestRepo(t)
	historical := "2020-01-01: historical note that must never be rewritten"
	findRecord(t, m, "a.txt").Modifications = []string{historical}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "a.txt", "alpha changed again\n")

	result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "new note",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(result.Changed) != 1 {
		t.Fatalf("changed = %+v", result.Changed)
	}
	reloaded, err := LoadRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	got := findRecord(t, reloaded, "a.txt").Modifications
	want := []string{historical, "2026-12-10: new note"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("modifications = %v, want %v", got, want)
	}
}

func TestRefreshDryRunWritesNothing(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "a.txt", "alpha changed\n")
	before, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root:   root,
		Date:   "2026-12-10",
		Note:   "dry run",
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(result.Changed) != 1 || result.Saved || result.SelfNoteAppended {
		t.Fatalf("dry run result = %+v", result)
	}
	after, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("dry run wrote the manifest")
	}
}

func TestRefreshNoChangesIsANoOp(t *testing.T) {
	root, _ := newTestRepo(t)
	before, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "nothing changed",
	})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(result.Changed) != 0 || result.Saved || result.SelfNoteAppended {
		t.Fatalf("refresh with no changes = %+v", result)
	}
	if len(result.Failures) != 0 {
		t.Fatalf("valid no-op reported failures: %v", failureCodes(result.Failures))
	}
	after, err := os.ReadFile(root + "/" + ManifestFilename)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refresh with no changes rewrote the manifest")
	}
}

func TestRefreshRefusesTrackedFileWithoutRecord(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "c.txt", "gamma\n")
	runGit(t, root, "add", "c.txt")
	_, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "add a file",
	})
	if err == nil || !strings.Contains(err.Error(), "provenance add") {
		t.Fatalf("refresh error = %v, want a refusal pointing at provenance add", err)
	}
}

func TestRefreshRefusesInvalidArguments(t *testing.T) {
	root, _ := newTestRepo(t)
	tests := []struct {
		name string
		date string
		note string
	}{
		{name: "empty date", date: "", note: "x"},
		{name: "malformed date", date: "2026-1-1", note: "x"},
		{name: "impossible date", date: "2026-13-01", note: "x"},
		{name: "empty note", date: "2026-12-10", note: ""},
		{name: "whitespace note", date: "2026-12-10", note: "   "},
		{name: "multi-line note", date: "2026-12-10", note: "line one\nline two"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
				Root: root,
				Date: tt.date,
				Note: tt.note,
			})
			if err == nil {
				t.Fatalf("Refresh accepted date=%q note=%q", tt.date, tt.note)
			}
		})
	}
}

func TestRefreshRefusesInvalidManifest(t *testing.T) {
	root := t.TempDir()
	m := minimalManifest()
	m.Files[0], m.Files[1] = m.Files[1], m.Files[0]
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q")
	runGit(t, root, "add", "--all")
	_, err := Refresh(context.Background(), ExecGit{}, RefreshOptions{
		Root: root,
		Date: "2026-12-10",
		Note: "should refuse",
	})
	if err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("refresh error = %v, want a structural refusal", err)
	}
}
