package provenance

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func minimalManifest() *Manifest {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	return &Manifest{
		SchemaVersion: SchemaVersion,
		ImportDate:    "2026-01-01",
		Scope:         "test",
		HashAlgorithm: HashAlgorithm,
		HashScope:     "test",
		Snapshots:     Snapshots{},
		Dependencies:  Dependencies{},
		NotImported:   NotImported{},
		Files: []FileRecord{
			{Path: "a.txt", Classification: ClassNew, Modifications: []string{}, Reason: "a", DestinationSHA256: stringPointer(a)},
			{Path: "b.txt", Classification: ClassNew, Modifications: []string{}, Reason: "b", DestinationSHA256: stringPointer(b)},
			{Path: SelfRecordPath, Classification: ClassNew, Modifications: []string{}, Reason: "self"},
		},
		QualityPass: QualityPass{Name: "test", Date: "2026-01-01", FixRounds: []string{}},
	}
}

func TestValidateStructureAcceptsMinimalManifest(t *testing.T) {
	if failures := ValidateStructure(minimalManifest()); len(failures) != 0 {
		t.Fatalf("minimal manifest has failures: %v", failureCodes(failures))
	}
}

func TestValidateStructureFailureClasses(t *testing.T) {
	commitA := strings.Repeat("a", 40)
	commitB := strings.Repeat("b", 40)
	sourceRecord := func() FileRecord {
		return FileRecord{
			Path:              "x.go",
			Classification:    ClassImportedModified,
			SourceRepository:  stringPointer("win-rdp-mcp"),
			SourceCommit:      stringPointer(commitA),
			SourcePath:        stringPointer("internal/x.go"),
			SourceSHA256:      stringPointer(strings.Repeat("c", 64)),
			SourceURL:         stringPointer("https://example.invalid/up"),
			SourceGitBlob:     stringPointer(strings.Repeat("d", 40)),
			LicenseBasis:      stringPointer("MIT"),
			Modifications:     []string{},
			Reason:            "imported test file",
			DestinationSHA256: stringPointer(strings.Repeat("e", 64)),
		}
	}

	tests := []struct {
		name   string
		code   string
		mutate func(*Manifest)
	}{
		{
			name: "duplicate path",
			code: "duplicate_path",
			mutate: func(m *Manifest) {
				m.Files = []FileRecord{m.Files[0], m.Files[0], m.Files[1], m.Files[2]}
			},
		},
		{
			name: "unsorted records",
			code: "records_unsorted",
			mutate: func(m *Manifest) {
				m.Files[0], m.Files[1] = m.Files[1], m.Files[0]
			},
		},
		{
			name: "self record not last",
			code: "self_record_not_last",
			mutate: func(m *Manifest) {
				self := m.Files[2]
				m.Files = []FileRecord{self, m.Files[0], m.Files[1]}
			},
		},
		{
			name: "self record missing",
			code: "self_record_missing",
			mutate: func(m *Manifest) {
				m.Files = m.Files[:2]
			},
		},
		{
			name: "self hash non null",
			code: "self_hash_non_null",
			mutate: func(m *Manifest) {
				m.Files[2].DestinationSHA256 = m.Files[0].DestinationSHA256
			},
		},
		{
			name: "new record with source field",
			code: "new_record_source_fields",
			mutate: func(m *Manifest) {
				m.Files[0].SourcePath = stringPointer("elsewhere/a.txt")
			},
		},
		{
			name: "unknown classification",
			code: "unknown_classification",
			mutate: func(m *Manifest) {
				m.Files[0].Classification = "copied-elsewhere"
			},
		},
		{
			name: "empty reason",
			code: "empty_reason",
			mutate: func(m *Manifest) {
				m.Files[0].Reason = ""
			},
		},
		{
			name: "invalid destination hash",
			code: "invalid_destination_hash",
			mutate: func(m *Manifest) {
				m.Files[0].DestinationSHA256 = stringPointer("not-a-hash")
			},
		},
		{
			name: "invalid reviewed base hash",
			code: "invalid_reviewed_base_hash",
			mutate: func(m *Manifest) {
				m.Files[0].ReviewedBaseDestinationSHA256 = stringPointer("zz")
			},
		},
		{
			name: "invalid path",
			code: "invalid_path",
			mutate: func(m *Manifest) {
				m.Files[0].Path = "../a.txt"
			},
		},
		{
			name: "invalid source path",
			code: "invalid_source_path",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				record.SourcePath = stringPointer("../x.go")
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
		{
			name: "sourced record missing fields",
			code: "sourced_record_missing_fields",
			mutate: func(m *Manifest) {
				m.Files = []FileRecord{{Path: "x.go", Classification: ClassImportedVerbatim, Modifications: []string{}, Reason: "x"}, m.Files[2]}
			},
		},
		{
			name: "source pin mismatch",
			code: "source_pin_mismatch",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				record.SourceCommit = stringPointer(commitB)
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
		{
			name: "source repository without pin",
			code: "source_repository_unknown",
			mutate: func(m *Manifest) {
				m.Files = []FileRecord{sourceRecord(), m.Files[2]}
			},
		},
		{
			name: "invalid snapshot pin",
			code: "snapshot_pin_invalid",
			mutate: func(m *Manifest) {
				m.Snapshots = Snapshots{"win-rdp-mcp": "main"}
			},
		},
		{
			name: "wrong schema version",
			code: "schema_version",
			mutate: func(m *Manifest) {
				m.SchemaVersion = 2
			},
		},
		{
			name: "wrong hash algorithm",
			code: "hash_algorithm",
			mutate: func(m *Manifest) {
				m.HashAlgorithm = "SHA-1"
			},
		},
		{
			name: "w1 path not new",
			code: "w1_record_not_new",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				record.Path = "internal/toolargs/x.go"
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
		{
			name: "invalid source blob",
			code: "invalid_source_blob",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				record.SourceGitBlob = stringPointer("blob")
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
		{
			name: "new self record with source path",
			code: "self_source_fields",
			mutate: func(m *Manifest) {
				m.Files[2].SourcePath = stringPointer("go.mod")
			},
		},
		{
			name: "verbatim record with differing hashes",
			code: "verbatim_hashes_differ",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				record.Classification = ClassImportedVerbatim
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
		{
			name: "modified record with identical hashes",
			code: "modified_hashes_equal",
			mutate: func(m *Manifest) {
				record := sourceRecord()
				record.DestinationSHA256 = record.SourceSHA256
				m.Snapshots = Snapshots{"win-rdp-mcp": commitA}
				m.Files = []FileRecord{record, m.Files[2]}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := minimalManifest()
			tt.mutate(m)
			failures := ValidateStructure(m)
			if !hasFailure(failures, tt.code) {
				t.Fatalf("expected failure %q, got %v", tt.code, failureCodes(failures))
			}
		})
	}
}

func TestValidateSelfRecordShapeIndependentOfClass(t *testing.T) {
	commit := strings.Repeat("a", 40)
	fabricated := strings.Repeat("e", 64)
	tests := []struct {
		name  string
		class Classification
	}{
		{name: "imported-modified self with source fields and fabricated hash", class: ClassImportedModified},
		{name: "imported-verbatim self with source fields and fabricated hash", class: ClassImportedVerbatim},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := minimalManifest()
			m.Snapshots = Snapshots{"win-rdp-mcp": commit}
			m.Files[2] = FileRecord{
				Path:              SelfRecordPath,
				Classification:    tt.class,
				SourceRepository:  stringPointer("win-rdp-mcp"),
				SourceCommit:      stringPointer(commit),
				SourcePath:        stringPointer("go.mod"),
				SourceSHA256:      stringPointer(strings.Repeat("c", 64)),
				SourceURL:         stringPointer("https://example.invalid/win-rdp-mcp"),
				SourceGitBlob:     stringPointer(strings.Repeat("d", 40)),
				LicenseBasis:      stringPointer("MIT"),
				Modifications:     []string{},
				Reason:            "self",
				DestinationSHA256: stringPointer(fabricated),
			}

			failures := ValidateStructure(m)
			for _, code := range []string{"self_class_not_new", "self_hash_non_null", "self_source_fields"} {
				if !hasFailure(failures, code) {
					t.Fatalf("expected failure %q, got %v", code, failureCodes(failures))
				}
			}
		})
	}
}

func TestValidatePathSet(t *testing.T) {
	m := minimalManifest()
	failures := ValidatePathSet(m, []string{"a.txt", "provenance.json", "extra.txt"})
	if !hasFailure(failures, "tracked_file_missing_record") {
		t.Fatalf("missing tracked_file_missing_record: %v", failureCodes(failures))
	}
	if !hasFailure(failures, "record_missing_tracked_file") {
		t.Fatalf("missing record_missing_tracked_file: %v", failureCodes(failures))
	}
	if failures := ValidatePathSet(m, []string{"a.txt", "b.txt", "provenance.json"}); len(failures) != 0 {
		t.Fatalf("exact path set has failures: %v", failureCodes(failures))
	}
}

func TestValidateNotices(t *testing.T) {
	failures := ValidateNotices([]string{"a.txt"})
	if len(failures) != len(requiredNotices) {
		t.Fatalf("got %d notice failures, want %d: %v", len(failures), len(requiredNotices), failureCodes(failures))
	}
	if failures := ValidateNotices(requiredNotices); len(failures) != 0 {
		t.Fatalf("present notices reported missing: %v", failureCodes(failures))
	}
}

func TestCheckDestinationHashes(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "a.txt", "alpha\n")
	writeTestFile(t, root, "b.txt", "beta\n")
	hash, err := HashFile(root, "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	hashB, err := HashFile(root, "b.txt")
	if err != nil {
		t.Fatal(err)
	}
	m := minimalManifest()
	m.Files[0].DestinationSHA256 = stringPointer(hash)
	m.Files[1].DestinationSHA256 = stringPointer(hashB)

	checked, failures := CheckDestinationHashes(root, m)
	if len(failures) != 0 || checked != 2 {
		t.Fatalf("checked=%d failures=%v, want checked=2 no failures", checked, failureCodes(failures))
	}

	writeTestFile(t, root, "a.txt", "changed\n")
	if _, failures := CheckDestinationHashes(root, m); !hasFailure(failures, "destination_hash_mismatch") {
		t.Fatalf("expected destination_hash_mismatch, got %v", failureCodes(failures))
	}

	if err := os.Remove(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if _, failures := CheckDestinationHashes(root, m); !hasFailure(failures, "destination_hash_error") {
		t.Fatalf("expected destination_hash_error, got %v", failureCodes(failures))
	}
}

func TestCheckDestinationHashesRejectsSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not generally available on Windows")
	}
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(outsideFile, filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	a := strings.Repeat("a", 64)
	m := &Manifest{
		SchemaVersion: SchemaVersion,
		HashAlgorithm: HashAlgorithm,
		Snapshots:     Snapshots{},
		Files: []FileRecord{
			{Path: "link.txt", Classification: ClassNew, Modifications: []string{}, Reason: "link", DestinationSHA256: stringPointer(a)},
			{Path: SelfRecordPath, Classification: ClassNew, Modifications: []string{}, Reason: "self"},
		},
	}
	if _, failures := CheckDestinationHashes(root, m); !hasFailure(failures, "destination_hash_error") {
		t.Fatalf("expected destination_hash_error for an escaping symlink, got %v", failureCodes(failures))
	}
}

func TestCheckSourcesAgainstRealGitRepository(t *testing.T) {
	sourceDir := t.TempDir()
	writeTestFile(t, sourceDir, "internal/x.go", "package x\n")
	runGit(t, sourceDir, "init", "-q")
	runGit(t, sourceDir, "add", "--all")
	runGit(t, sourceDir, "commit", "-q", "-m", "source")
	commit := runGit(t, sourceDir, "rev-parse", "HEAD")

	blob, err := BlobID(context.Background(), ExecGit{}, sourceDir, commit, "internal/x.go")
	if err != nil {
		t.Fatalf("blob id: %v", err)
	}
	sourceSHA := SHA256Hex([]byte("package x\n"))
	destinationSHA := sourceSHA

	m := &Manifest{
		SchemaVersion: SchemaVersion,
		HashAlgorithm: HashAlgorithm,
		Snapshots:     Snapshots{"win-rdp-mcp": commit},
		Dependencies:  Dependencies{},
		NotImported:   NotImported{},
		Files: []FileRecord{
			{
				Path:              "x.go",
				Classification:    ClassImportedVerbatim,
				SourceRepository:  stringPointer("win-rdp-mcp"),
				SourceCommit:      stringPointer(commit),
				SourcePath:        stringPointer("internal/x.go"),
				SourceSHA256:      stringPointer(sourceSHA),
				SourceURL:         stringPointer("https://example.invalid/win-rdp-mcp"),
				SourceGitBlob:     stringPointer(blob),
				LicenseBasis:      stringPointer("MIT"),
				Modifications:     []string{},
				Reason:            "imported source file",
				DestinationSHA256: stringPointer(destinationSHA),
			},
			{Path: SelfRecordPath, Classification: ClassNew, Modifications: []string{}, Reason: "self"},
		},
		QualityPass: QualityPass{FixRounds: []string{}},
	}

	if failures := ValidateStructure(m); len(failures) != 0 {
		t.Fatalf("fixture is structurally invalid: %v", failureCodes(failures))
	}
	checkouts := map[string]string{"win-rdp-mcp": sourceDir}
	if failures := CheckSources(context.Background(), ExecGit{}, m, checkouts); len(failures) != 0 {
		t.Fatalf("CheckSources failed: %v", failures)
	}

	noMapping := CheckSources(context.Background(), ExecGit{}, m, map[string]string{})
	if !hasFailure(noMapping, "source_checkout_missing") {
		t.Fatalf("missing mapping was skipped: %v", failureCodes(noMapping))
	}

	badSHA := m.Clone()
	badSHA.Files[0].SourceSHA256 = stringPointer(strings.Repeat("b", 64))
	if failures := CheckSources(context.Background(), ExecGit{}, badSHA, checkouts); !hasFailure(failures, "source_sha_mismatch") {
		t.Fatalf("expected source_sha_mismatch, got %v", failureCodes(failures))
	}

	badBlob := m.Clone()
	badBlob.Files[0].SourceGitBlob = stringPointer(strings.Repeat("b", 40))
	if failures := CheckSources(context.Background(), ExecGit{}, badBlob, checkouts); !hasFailure(failures, "source_git_blob_mismatch") {
		t.Fatalf("expected source_git_blob_mismatch, got %v", failureCodes(failures))
	}

	badPath := m.Clone()
	badPath.Files[0].SourcePath = stringPointer("internal/missing.go")
	if failures := CheckSources(context.Background(), ExecGit{}, badPath, checkouts); !hasFailure(failures, "source_read_error") {
		t.Fatalf("expected source_read_error, got %v", failureCodes(failures))
	}
}

func TestVerifyManifestIntegration(t *testing.T) {
	root, _ := newTestRepo(t)
	report := Verify(context.Background(), ExecGit{}, VerifyOptions{Root: root})
	if !report.Pass {
		t.Fatalf("valid repository failed verification: %v", report.Failures)
	}
	if report.Tracked != report.Records {
		t.Fatalf("tracked=%d records=%d", report.Tracked, report.Records)
	}
	if report.Tracked != 6 {
		t.Fatalf("tracked=%d, want 6", report.Tracked)
	}

	writeTestFile(t, root, "a.txt", "changed after manifest\n")
	report = Verify(context.Background(), ExecGit{}, VerifyOptions{Root: root})
	if report.Pass {
		t.Fatal("changed file passed verification")
	}
	if !hasFailure(report.Failures, "destination_hash_mismatch") {
		t.Fatalf("expected destination_hash_mismatch, got %v", failureCodes(report.Failures))
	}
}
