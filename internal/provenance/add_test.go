package provenance

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestAddNewRecord(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "0-first.txt", "first\n")
	runGit(t, root, "add", "0-first.txt")

	result, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:           root,
		Path:           "0-first.txt",
		Classification: ClassNew,
		Reason:         "test fixture added by the tool",
	})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if result.Records != 7 {
		t.Fatalf("records = %d, want 7", result.Records)
	}
	if result.Record.Classification != ClassNew {
		t.Fatalf("classification = %q", result.Record.Classification)
	}
	for name, pointer := range map[string]*string{
		"source_repository": result.Record.SourceRepository,
		"source_commit":     result.Record.SourceCommit,
		"source_path":       result.Record.SourcePath,
		"source_sha256":     result.Record.SourceSHA256,
		"source_url":        result.Record.SourceURL,
		"source_git_blob":   result.Record.SourceGitBlob,
		"license_basis":     result.Record.LicenseBasis,
	} {
		if pointer != nil {
			t.Fatalf("new record carries %s", name)
		}
	}
	if len(result.Record.Modifications) != 0 {
		t.Fatalf("new record carries modifications: %v", result.Record.Modifications)
	}
	fresh, err := HashFile(root, "0-first.txt")
	if err != nil {
		t.Fatal(err)
	}
	if result.Record.DestinationSHA256 == nil || *result.Record.DestinationSHA256 != fresh {
		t.Fatal("new record destination hash is wrong")
	}

	reloaded, err := LoadRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Files[0].Path != "0-first.txt" {
		t.Fatalf("record was not inserted in sorted position: first is %s", reloaded.Files[0].Path)
	}
	if reloaded.Files[len(reloaded.Files)-1].Path != SelfRecordPath {
		t.Fatal("self record is not last after add")
	}
	report := Verify(context.Background(), ExecGit{}, VerifyOptions{Root: root})
	if !report.Pass {
		t.Fatalf("repository failed verification after add: %v", report.Failures)
	}
}

func TestAddImportedRecordDerivesSourceFacts(t *testing.T) {
	sourceDir, commit := newSourceRepo(t, "internal/x.go", "package x\n")
	root, m := newTestRepo(t)
	m.Snapshots = Snapshots{"win-rdp-mcp": commit}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", "package x\n")
	runGit(t, root, "add", "x.go")

	result, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:             root,
		Path:             "x.go",
		Classification:   ClassImportedVerbatim,
		Reason:           "Imported fixture copied from the pinned snapshot.",
		SourceRepository: "win-rdp-mcp",
		SourceDir:        sourceDir,
		SourcePath:       "internal/x.go",
		SourceURL:        "https://example.invalid/win-rdp-mcp",
		LicenseBasis:     "MIT",
	})
	if err != nil {
		t.Fatalf("add imported: %v", err)
	}
	record := result.Record
	if record.SourceCommit == nil || *record.SourceCommit != commit {
		t.Fatalf("source_commit = %v, want %s", record.SourceCommit, commit)
	}
	wantSHA := SHA256Hex([]byte("package x\n"))
	if record.SourceSHA256 == nil || *record.SourceSHA256 != wantSHA {
		t.Fatalf("source_sha256 = %v, want %s", record.SourceSHA256, wantSHA)
	}
	blob, err := BlobID(context.Background(), ExecGit{}, sourceDir, commit, "internal/x.go")
	if err != nil {
		t.Fatal(err)
	}
	if record.SourceGitBlob == nil || *record.SourceGitBlob != blob {
		t.Fatalf("source_git_blob = %v, want %s", record.SourceGitBlob, blob)
	}
	if record.SourceURL == nil || *record.SourceURL != "https://example.invalid/win-rdp-mcp" {
		t.Fatalf("source_url = %v", record.SourceURL)
	}
	if record.LicenseBasis == nil || *record.LicenseBasis != "MIT" {
		t.Fatalf("license_basis = %v", record.LicenseBasis)
	}

	if failures := ValidateStructure(mustLoad(t, root)); len(failures) != 0 {
		t.Fatalf("added imported record is structurally invalid: %v", failureCodes(failures))
	}
}

func TestAddImportedModifiedRecordDerivesSourceFacts(t *testing.T) {
	sourceDir, commit := newSourceRepo(t, "internal/x.go", "package x\n")
	root, m := newTestRepo(t)
	m.Snapshots = Snapshots{"win-rdp-mcp": commit}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", "package x // local copy\n")
	runGit(t, root, "add", "x.go")

	result, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:             root,
		Path:             "x.go",
		Classification:   ClassImportedModified,
		Reason:           "Imported fixture with a documented local change.",
		SourceRepository: "win-rdp-mcp",
		SourceDir:        sourceDir,
		SourcePath:       "internal/x.go",
		SourceURL:        "https://example.invalid/win-rdp-mcp",
		LicenseBasis:     "MIT",
	})
	if err != nil {
		t.Fatalf("add imported-modified: %v", err)
	}
	record := result.Record
	wantSource := SHA256Hex([]byte("package x\n"))
	wantDestination := SHA256Hex([]byte("package x // local copy\n"))
	if record.SourceSHA256 == nil || *record.SourceSHA256 != wantSource {
		t.Fatalf("source_sha256 = %v, want %s", record.SourceSHA256, wantSource)
	}
	if record.DestinationSHA256 == nil || *record.DestinationSHA256 != wantDestination {
		t.Fatalf("destination_sha256 = %v, want %s", record.DestinationSHA256, wantDestination)
	}
	if *record.SourceSHA256 == *record.DestinationSHA256 {
		t.Fatal("imported-modified record stored equal digests")
	}
	if failures := ValidateStructure(mustLoad(t, root)); len(failures) != 0 {
		t.Fatalf("added imported-modified record is structurally invalid: %v", failureCodes(failures))
	}
}

func TestAddRefusesClassificationContradictingBytes(t *testing.T) {
	sourceDir, commit := newSourceRepo(t, "internal/x.go", "package x\n")
	tests := []struct {
		name    string
		content string
		class   Classification
		want    string
	}{
		{
			name:    "verbatim with changed bytes",
			content: "package x // local copy\n",
			class:   ClassImportedVerbatim,
			want:    "imported-verbatim requires identical",
		},
		{
			name:    "modified with identical bytes",
			content: "package x\n",
			class:   ClassImportedModified,
			want:    "imported-modified requires changed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, m := newTestRepo(t)
			m.Snapshots = Snapshots{"win-rdp-mcp": commit}
			if err := SaveRoot(root, m); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, root, "x.go", tt.content)
			runGit(t, root, "add", "x.go")

			_, err := Add(context.Background(), ExecGit{}, AddOptions{
				Root:             root,
				Path:             "x.go",
				Classification:   tt.class,
				Reason:           "contradictory classification fixture",
				SourceRepository: "win-rdp-mcp",
				SourceDir:        sourceDir,
				SourcePath:       "internal/x.go",
				SourceURL:        "https://example.invalid/win-rdp-mcp",
				LicenseBasis:     "MIT",
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Add error = %v, want substring %q", err, tt.want)
			}
			if reloaded := mustLoad(t, root); len(reloaded.Files) != len(m.Files) {
				t.Fatalf("refused add wrote a record: %d -> %d", len(m.Files), len(reloaded.Files))
			}
		})
	}
}

func TestAddRefusesUntrackedFile(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "untracked.txt", "not in git\n")
	_, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:           root,
		Path:           "untracked.txt",
		Classification: ClassNew,
		Reason:         "should be refused",
	})
	if err == nil || !strings.Contains(err.Error(), "git add") {
		t.Fatalf("add error = %v, want a refusal pointing at git add", err)
	}
}

func TestAddRefusesDuplicateRecord(t *testing.T) {
	root, _ := newTestRepo(t)
	_, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:           root,
		Path:           "a.txt",
		Classification: ClassNew,
		Reason:         "duplicate",
	})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("add error = %v, want a duplicate refusal", err)
	}
}

func TestAddRefusesInvalidInput(t *testing.T) {
	root, _ := newTestRepo(t)
	writeTestFile(t, root, "c.txt", "gamma\n")
	runGit(t, root, "add", "c.txt")
	abs, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		opts AddOptions
		want string
	}{
		{
			name: "unknown classification",
			opts: AddOptions{Path: "c.txt", Classification: "copied", Reason: "x"},
			want: "not supported",
		},
		{
			name: "empty reason",
			opts: AddOptions{Path: "c.txt", Classification: ClassNew, Reason: "  "},
			want: "reason must not be empty",
		},
		{
			name: "traversal path",
			opts: AddOptions{Path: "../c.txt", Classification: ClassNew, Reason: "x"},
			want: "invalid relative path",
		},
		{
			name: "absolute path",
			opts: AddOptions{Path: abs + "/c.txt", Classification: ClassNew, Reason: "x"},
			want: "invalid relative path",
		},
		{
			name: "new with source fields",
			opts: AddOptions{Path: "c.txt", Classification: ClassNew, Reason: "x", SourcePath: "c.txt"},
			want: "take no source fields",
		},
		{
			name: "imported without source mapping",
			opts: AddOptions{Path: "c.txt", Classification: ClassImportedVerbatim, Reason: "x"},
			want: "require --source",
		},
		{
			name: "imported without source path",
			opts: AddOptions{Path: "c.txt", Classification: ClassImportedVerbatim, Reason: "x", SourceRepository: "win-rdp-mcp", SourceDir: root},
			want: "source-path",
		},
		{
			name: "imported with unknown repository",
			opts: AddOptions{
				Path: "c.txt", Classification: ClassImportedVerbatim, Reason: "x",
				SourceRepository: "unknown", SourceDir: root, SourcePath: "c.txt",
				SourceURL: "https://example.invalid/x", LicenseBasis: "MIT",
			},
			want: "no pin",
		},
		{
			name: "imported with invalid url",
			opts: AddOptions{
				Path: "c.txt", Classification: ClassImportedVerbatim, Reason: "x",
				SourceRepository: "win-rdp-mcp", SourceDir: root, SourcePath: "c.txt",
				SourceURL: "not a url", LicenseBasis: "MIT",
			},
			want: "http(s)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Root = root
			_, err := Add(context.Background(), ExecGit{}, tt.opts)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Add error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestAddRefusesUnavailableSourceFile(t *testing.T) {
	sourceDir, commit := newSourceRepo(t, "internal/x.go", "package x\n")
	root, m := newTestRepo(t)
	m.Snapshots = Snapshots{"win-rdp-mcp": commit}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", "package x\n")
	runGit(t, root, "add", "x.go")
	_, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:             root,
		Path:             "x.go",
		Classification:   ClassImportedVerbatim,
		Reason:           "missing source file",
		SourceRepository: "win-rdp-mcp",
		SourceDir:        sourceDir,
		SourcePath:       "internal/missing.go",
		SourceURL:        "https://example.invalid/win-rdp-mcp",
		LicenseBasis:     "MIT",
	})
	if err == nil || !strings.Contains(err.Error(), "internal/missing.go") {
		t.Fatalf("add error = %v, want a missing source file failure", err)
	}
}

func TestAddRefusesCommitMissingFromCheckout(t *testing.T) {
	sourceDir, _ := newSourceRepo(t, "internal/x.go", "package x\n")
	root, m := newTestRepo(t)
	m.Snapshots = Snapshots{"win-rdp-mcp": strings.Repeat("f", 40)}
	if err := SaveRoot(root, m); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, root, "x.go", "package x\n")
	runGit(t, root, "add", "x.go")
	_, err := Add(context.Background(), ExecGit{}, AddOptions{
		Root:             root,
		Path:             "x.go",
		Classification:   ClassImportedVerbatim,
		Reason:           "unknown commit",
		SourceRepository: "win-rdp-mcp",
		SourceDir:        sourceDir,
		SourcePath:       "internal/x.go",
		SourceURL:        "https://example.invalid/win-rdp-mcp",
		LicenseBasis:     "MIT",
	})
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("add error = %v, want an unavailable commit refusal", err)
	}
}

func mustLoad(t *testing.T, root string) *Manifest {
	t.Helper()
	m, err := LoadRoot(root)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	return m
}
