package provenance

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRealManifestRoundTrip proves the serializer reproduces the checked-in
// provenance.json byte for byte. This is the append-only safety net: a refresh
// must not churn untouched records.
func TestRealManifestRoundTrip(t *testing.T) {
	path := filepath.Join("..", "..", ManifestFilename)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	m, err := Load(path)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	rendered, err := MarshalCanonical(m)
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if !bytes.Equal(original, rendered) {
		t.Fatalf("canonical round trip changed %s: original %d bytes sha256 %s, rendered %d bytes sha256 %s",
			path, len(original), SHA256Hex(original), len(rendered), SHA256Hex(rendered))
	}

	self, ok := m.SelfRecord()
	if !ok {
		t.Fatal("self record is not last")
	}
	if self.DestinationSHA256 != nil {
		t.Fatal("self record has a non-null destination_sha256")
	}
	seen := map[string]bool{}
	for i, record := range m.Files {
		if record.Path == SelfRecordPath {
			continue
		}
		if seen[record.Path] {
			t.Fatalf("duplicate record %s", record.Path)
		}
		seen[record.Path] = true
		if i+1 < len(m.Files) && record.Path > m.Files[i+1].Path && m.Files[i+1].Path != SelfRecordPath {
			t.Fatalf("non-self records are unsorted at %s", record.Path)
		}
	}
}

func TestMarshalCanonicalKeepsHTMLCharactersAndUnicode(t *testing.T) {
	m := &Manifest{
		SchemaVersion: SchemaVersion,
		ImportDate:    "2026-01-01",
		Scope:         "a<b>&c — итог",
		HashAlgorithm: HashAlgorithm,
		HashScope:     "test",
		Snapshots:     Snapshots{},
		Files: []FileRecord{{
			Path:           SelfRecordPath,
			Classification: ClassNew,
			Modifications:  []string{},
			Reason:         "a<b>&c",
		}},
		QualityPass: QualityPass{FixRounds: []string{}},
	}
	rendered, err := MarshalCanonical(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	text := string(rendered)
	for _, forbidden := range []string{`\u003c`, `\u003e`, `\u0026`, `\u2014`} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("canonical JSON escaped %q:\n%s", forbidden, text)
		}
	}
	for _, want := range []string{"a<b>&c", "—", "итог"} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical JSON lost %q:\n%s", want, text)
		}
	}
	if !strings.HasSuffix(text, "}\n") {
		t.Fatalf("canonical JSON must end with exactly one newline, got %q", text[len(text)-3:])
	}
}

func TestLoadRejectsInvalidInput(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte{0xff, 0xfe, '{', '}'}, 0o644); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{empty, invalid, broken, filepath.Join(dir, "missing.json")} {
		if _, err := Load(path); err == nil {
			t.Fatalf("Load(%s) accepted invalid input", path)
		}
	}
}

func TestUnknownFieldsSurviveRoundTrip(t *testing.T) {
	input := `{
  "schema_version": 1,
  "import_date": "2026-01-01",
  "scope": "test",
  "hash_algorithm": "SHA-256",
  "hash_scope": "test",
  "snapshots": {},
  "dependencies": {"future_dependency": {"module": "x"}},
  "files": [
    {
      "path": "a.txt",
      "classification": "new",
      "source_repository": null,
      "source_commit": null,
      "source_path": null,
      "source_sha256": null,
      "modifications": [],
      "reason": "test",
      "destination_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "future_record_field": 7
    },
    {
      "path": "provenance.json",
      "classification": "new",
      "source_repository": null,
      "source_commit": null,
      "source_path": null,
      "source_sha256": null,
      "modifications": [],
      "reason": "self",
      "destination_sha256": null
    }
  ],
  "not_imported": {},
  "quality_pass": {"name": "test", "date": "2026-01-01", "reviewed_base": "", "scope": "", "fix_rounds": []},
  "future_top_level": true
}`
	var m Manifest
	if err := json.Unmarshal([]byte(input), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	rendered, err := MarshalCanonical(&m)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	text := string(rendered)
	for _, want := range []string{"future_top_level", "future_dependency", "future_record_field"} {
		if !strings.Contains(text, want) {
			t.Fatalf("unknown field %q was dropped:\n%s", want, text)
		}
	}
}

func TestSnapshotsMarshalInHistoricalOrder(t *testing.T) {
	m := &Manifest{
		SchemaVersion: SchemaVersion,
		HashAlgorithm: HashAlgorithm,
		Snapshots: Snapshots{
			"ssh-mcp":     strings.Repeat("b", 40),
			"win-rdp-mcp": strings.Repeat("a", 40),
		},
		Files: []FileRecord{{
			Path:           SelfRecordPath,
			Classification: ClassNew,
			Modifications:  []string{},
			Reason:         "self",
		}},
		QualityPass: QualityPass{FixRounds: []string{}},
	}
	rendered, err := MarshalCanonical(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	win := bytes.Index(rendered, []byte(`"win-rdp-mcp"`))
	ssh := bytes.Index(rendered, []byte(`"ssh-mcp"`))
	if win < 0 || ssh < 0 || win > ssh {
		t.Fatalf("snapshot order is not historical:\n%s", rendered)
	}
}

func TestSaveIsCanonicalAndAtomic(t *testing.T) {
	root := t.TempDir()
	m := &Manifest{
		SchemaVersion: SchemaVersion,
		ImportDate:    "2026-01-01",
		Scope:         "test",
		HashAlgorithm: HashAlgorithm,
		HashScope:     "test",
		Snapshots:     Snapshots{},
		Files: []FileRecord{{
			Path:           SelfRecordPath,
			Classification: ClassNew,
			Modifications:  []string{},
			Reason:         "self",
		}},
		QualityPass: QualityPass{FixRounds: []string{}},
	}
	path := filepath.Join(root, "deep", "provenance.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, m); err != nil {
		t.Fatalf("save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := MarshalCanonical(m)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("Save wrote non-canonical bytes")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("Save left temporary files behind: %v", entries)
	}
}

func TestHashHelpers(t *testing.T) {
	if got := SHA256Hex([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("SHA256Hex(abc) = %s", got)
	}
	if !ValidSHA256(strings.Repeat("a", 64)) || ValidSHA256(strings.Repeat("A", 64)) || ValidSHA256("abc") {
		t.Fatal("ValidSHA256 accepted or rejected the wrong value")
	}
	if !ValidGitObjectID(strings.Repeat("a", 40)) || !ValidGitObjectID(strings.Repeat("a", 64)) || ValidGitObjectID("xyz") {
		t.Fatal("ValidGitObjectID accepted or rejected the wrong value")
	}
}

func TestValidateRelativePath(t *testing.T) {
	valid := []string{"a.txt", "internal/provenance/manifest.go", "a b/c.txt", "testdata/contracts/x.json"}
	invalid := []string{"", ".", "..", "/abs", "../escape", "a/../b", "a//b", "a/", "./a", "a\x00b", "a\\b"}
	for _, path := range valid {
		if err := ValidateRelativePath(path); err != nil {
			t.Errorf("ValidateRelativePath(%q) = %v, want nil", path, err)
		}
	}
	for _, path := range invalid {
		if err := ValidateRelativePath(path); err == nil {
			t.Errorf("ValidateRelativePath(%q) = nil, want error", path)
		}
	}
}
