package provenance

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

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
