package provenance

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Failure is one verification failure. Code is stable and scriptable; Path
// identifies the manifest record or file at fault when applicable.
type Failure struct {
	Code    string `json:"code"`
	Path    string `json:"path,omitempty"`
	Message string `json:"message"`
}

// String renders a failure for human-readable gate output.
func (f Failure) String() string {
	if f.Path == "" {
		return fmt.Sprintf("%s: %s", f.Code, f.Message)
	}
	return fmt.Sprintf("%s: %s: %s", f.Code, f.Path, f.Message)
}

func fail(format string, args ...any) Failure {
	return Failure{Code: "internal", Message: fmt.Sprintf(format, args...)}
}

func recordFail(code string, record FileRecord, format string, args ...any) Failure {
	return Failure{Code: code, Path: record.Path, Message: fmt.Sprintf(format, args...)}
}

// w1PathPrefixes are the shared-contract paths that must be project-authored
// rather than imported from an upstream snapshot.
var w1PathPrefixes = []string{
	"internal/contract/",
	"internal/toolargs/",
	"testdata/contracts/",
}

// requiredNotices are license/attribution files that must be tracked.
var requiredNotices = []string{
	"LICENSE",
	"NOTICE",
	"internal/grdp/LICENSE",
}

// ValidateStructure performs every check that depends only on the manifest
// contents. File hashes and source checkouts are verified separately.
func ValidateStructure(m *Manifest) []Failure {
	if m == nil {
		return []Failure{{Code: "manifest_missing", Message: "manifest is nil"}}
	}
	var failures []Failure

	if m.SchemaVersion != SchemaVersion {
		failures = append(failures, Failure{
			Code:    "schema_version",
			Message: fmt.Sprintf("schema_version is %d, want %d", m.SchemaVersion, SchemaVersion),
		})
	}
	if m.HashAlgorithm != HashAlgorithm {
		failures = append(failures, Failure{
			Code:    "hash_algorithm",
			Message: fmt.Sprintf("hash_algorithm is %q, want %q", m.HashAlgorithm, HashAlgorithm),
		})
	}
	for repository, commit := range m.Snapshots {
		if !ValidGitObjectID(commit) {
			failures = append(failures, Failure{
				Code:    "snapshot_pin_invalid",
				Path:    repository,
				Message: fmt.Sprintf("snapshot pin %q is not a lowercase hexadecimal Git object id", commit),
			})
		}
	}

	if len(m.Files) == 0 {
		return append(failures, Failure{Code: "self_record_missing", Path: SelfRecordPath, Message: "manifest has no file records"})
	}

	seen := make(map[string]int, len(m.Files))
	selfIndex := -1
	for i, record := range m.Files {
		if previous, ok := seen[record.Path]; ok {
			failures = append(failures, Failure{
				Code:    "duplicate_path",
				Path:    record.Path,
				Message: fmt.Sprintf("path appears at records %d and %d", previous, i),
			})
		} else {
			seen[record.Path] = i
		}
		if record.Path == SelfRecordPath && selfIndex == -1 {
			selfIndex = i
		}
	}

	// Non-self records must be strictly sorted. Self-path records are excluded
	// here so a misplaced self record is reported precisely instead of as an
	// ordering failure.
	paths := make([]string, 0, len(m.Files))
	for _, record := range m.Files {
		if record.Path != SelfRecordPath {
			paths = append(paths, record.Path)
		}
	}
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)
	for i := range paths {
		if paths[i] != sorted[i] {
			failures = append(failures, Failure{
				Code:    "records_unsorted",
				Path:    paths[i],
				Message: fmt.Sprintf("non-self records are not sorted at index %d (want %q)", i, sorted[i]),
			})
			break
		}
	}

	if selfIndex == -1 {
		failures = append(failures, Failure{
			Code:    "self_record_missing",
			Path:    SelfRecordPath,
			Message: "manifest has no self record",
		})
	} else if selfIndex != len(m.Files)-1 {
		failures = append(failures, Failure{
			Code:    "self_record_not_last",
			Path:    SelfRecordPath,
			Message: fmt.Sprintf("self record is at index %d of %d", selfIndex, len(m.Files)),
		})
	}

	for _, record := range m.Files {
		isSelf := record.Path == SelfRecordPath
		failures = append(failures, validateRecord(record, isSelf, m)...)
	}
	return failures
}

func validateRecord(record FileRecord, isSelf bool, m *Manifest) []Failure {
	var failures []Failure

	if err := ValidateRelativePath(record.Path); err != nil {
		failures = append(failures, recordFail("invalid_path", record, "%v", err))
	}
	if record.Reason == "" {
		failures = append(failures, recordFail("empty_reason", record, "reason must not be empty"))
	}
	if !record.Classification.Valid() {
		failures = append(failures, recordFail("unknown_classification", record, "classification %q is not supported", record.Classification))
	}
	for _, prefix := range w1PathPrefixes {
		if strings.HasPrefix(record.Path, prefix) && record.Classification != ClassNew {
			failures = append(failures, recordFail("w1_record_not_new", record, "shared-contract path must be classified new, got %q", record.Classification))
		}
	}
	if record.ReviewedBaseDestinationSHA256 != nil && !ValidSHA256(*record.ReviewedBaseDestinationSHA256) {
		failures = append(failures, recordFail("invalid_reviewed_base_hash", record, "reviewed_base_destination_sha256 is not a lowercase SHA-256 digest"))
	}
	if record.DestinationSHA256 != nil && !ValidSHA256(*record.DestinationSHA256) {
		failures = append(failures, recordFail("invalid_destination_hash", record, "destination_sha256 is not a lowercase SHA-256 digest"))
	}

	// The self record's shape is enforced independently of the classification
	// switch. A manifest can never claim that it was imported, carry source
	// fields, or need a destination digest of itself.
	if isSelf {
		if record.Classification != ClassNew {
			failures = append(failures, recordFail("self_class_not_new", record, "self record must be classified new, got %q", record.Classification))
		}
		if record.DestinationSHA256 != nil {
			failures = append(failures, recordFail("self_hash_non_null", record, "self record must have a null destination_sha256"))
		}
		if fields := recordSourceFields(record); len(fields) > 0 {
			failures = append(failures, recordFail("self_source_fields", record, "self record carries source fields: %s", strings.Join(fields, ", ")))
		}
	}

	switch record.Classification {
	case ClassNew:
		if !isSelf {
			if fields := recordSourceFields(record); len(fields) > 0 {
				failures = append(failures, recordFail("new_record_source_fields", record, "new record carries source fields: %s", strings.Join(fields, ", ")))
			}
			if record.DestinationSHA256 == nil {
				failures = append(failures, recordFail("missing_destination_hash", record, "non-self record must have a destination_sha256"))
			}
		}
	case ClassImportedVerbatim, ClassImportedModified:
		missing := missingSourceFields(record)
		if len(missing) > 0 {
			failures = append(failures, recordFail("sourced_record_missing_fields", record, "imported record is missing: %s", strings.Join(missing, ", ")))
		}
		if record.DestinationSHA256 == nil {
			failures = append(failures, recordFail("missing_destination_hash", record, "imported record must have a destination_sha256"))
		}
		if record.SourceCommit != nil && !ValidGitObjectID(*record.SourceCommit) {
			failures = append(failures, recordFail("invalid_source_commit", record, "source_commit is not a lowercase hexadecimal Git object id"))
		}
		if record.SourcePath != nil {
			if err := ValidateRelativePath(*record.SourcePath); err != nil {
				failures = append(failures, recordFail("invalid_source_path", record, "%v", err))
			}
		}
		if record.SourceSHA256 != nil && !ValidSHA256(*record.SourceSHA256) {
			failures = append(failures, recordFail("invalid_source_hash", record, "source_sha256 is not a lowercase SHA-256 digest"))
		}
		if record.SourceGitBlob != nil && !ValidGitObjectID(*record.SourceGitBlob) {
			failures = append(failures, recordFail("invalid_source_blob", record, "source_git_blob is not a lowercase hexadecimal Git object id"))
		}
		if record.SourceRepository != nil {
			if pin, ok := m.Snapshots.Lookup(*record.SourceRepository); !ok {
				failures = append(failures, recordFail("source_repository_unknown", record, "source_repository %q has no snapshot pin", *record.SourceRepository))
			} else if record.SourceCommit != nil && *record.SourceCommit != pin {
				failures = append(failures, recordFail("source_pin_mismatch", record, "source_commit %s does not match snapshot pin %s for %s", *record.SourceCommit, pin, *record.SourceRepository))
			}
		}
		// The classification names are a verified invariant, not a label: a
		// verbatim copy has identical source and destination bytes, while a
		// modified copy differs. Missing hashes are reported above.
		if record.SourceSHA256 != nil && record.DestinationSHA256 != nil {
			switch record.Classification {
			case ClassImportedVerbatim:
				if *record.SourceSHA256 != *record.DestinationSHA256 {
					failures = append(failures, recordFail("verbatim_hashes_differ", record, "imported-verbatim record has source_sha256 %s and destination_sha256 %s; verbatim content requires equality", *record.SourceSHA256, *record.DestinationSHA256))
				}
			case ClassImportedModified:
				if *record.SourceSHA256 == *record.DestinationSHA256 {
					failures = append(failures, recordFail("modified_hashes_equal", record, "imported-modified record has identical source_sha256 and destination_sha256; use imported-verbatim for an unchanged copy"))
				}
			}
		}
	case "":
		// The unknown-classification failure above already reports this.
	default:
		// Unknown classifications are rejected above; do not guess at source
		// shape expectations for them.
	}
	return failures
}

func recordSourceFields(record FileRecord) []string {
	var fields []string
	add := func(name string, value *string) {
		if value != nil {
			fields = append(fields, name)
		}
	}
	add("source_repository", record.SourceRepository)
	add("source_commit", record.SourceCommit)
	add("source_path", record.SourcePath)
	add("source_sha256", record.SourceSHA256)
	add("source_url", record.SourceURL)
	add("source_git_blob", record.SourceGitBlob)
	add("license_basis", record.LicenseBasis)
	return fields
}

func missingSourceFields(record FileRecord) []string {
	var missing []string
	add := func(name string, value *string) {
		if value == nil || *value == "" {
			missing = append(missing, name)
		}
	}
	add("source_repository", record.SourceRepository)
	add("source_commit", record.SourceCommit)
	add("source_path", record.SourcePath)
	add("source_sha256", record.SourceSHA256)
	add("source_url", record.SourceURL)
	add("source_git_blob", record.SourceGitBlob)
	add("license_basis", record.LicenseBasis)
	return missing
}

// ValidatePathSet compares the manifest record paths with the tracked file
// list. Both directions are failures: a tracked file without a record and a
// record without a tracked file.
func ValidatePathSet(m *Manifest, tracked []string) []Failure {
	if m == nil {
		return []Failure{{Code: "manifest_missing", Message: "manifest is nil"}}
	}
	records := make(map[string]bool, len(m.Files))
	for _, record := range m.Files {
		records[record.Path] = true
	}
	trackedSet := make(map[string]bool, len(tracked))
	for _, path := range tracked {
		trackedSet[path] = true
	}

	var missing, unexpected []string
	for _, path := range tracked {
		if !records[path] {
			missing = append(missing, path)
		}
	}
	for _, record := range m.Files {
		if !trackedSet[record.Path] {
			unexpected = append(unexpected, record.Path)
		}
	}
	sort.Strings(missing)
	sort.Strings(unexpected)

	var failures []Failure
	if len(missing) > 0 {
		failures = append(failures, Failure{
			Code:    "tracked_file_missing_record",
			Message: fmt.Sprintf("%d tracked file(s) have no manifest record: %s", len(missing), summarizePaths(missing)),
		})
	}
	if len(unexpected) > 0 {
		failures = append(failures, Failure{
			Code:    "record_missing_tracked_file",
			Message: fmt.Sprintf("%d manifest record(s) are not tracked: %s", len(unexpected), summarizePaths(unexpected)),
		})
	}
	return failures
}

func summarizePaths(paths []string) string {
	const max = 10
	if len(paths) <= max {
		return strings.Join(paths, ", ")
	}
	return strings.Join(paths[:max], ", ") + fmt.Sprintf(", ... (%d more)", len(paths)-max)
}

// ValidateNotices checks that the retained license notices are tracked.
func ValidateNotices(tracked []string) []Failure {
	set := make(map[string]bool, len(tracked))
	for _, path := range tracked {
		set[path] = true
	}
	var failures []Failure
	for _, notice := range requiredNotices {
		if !set[notice] {
			failures = append(failures, Failure{
				Code:    "notice_missing",
				Path:    notice,
				Message: "required license notice is not tracked",
			})
		}
	}
	return failures
}

// CheckDestinationHashes hashes every non-self record and compares the result
// with destination_sha256. The returned count is the number of files that were
// successfully hashed.
func CheckDestinationHashes(root string, m *Manifest) (int, []Failure) {
	if m == nil {
		return 0, []Failure{{Code: "manifest_missing", Message: "manifest is nil"}}
	}
	checked := 0
	var failures []Failure
	for _, record := range m.Files {
		if record.Path == SelfRecordPath {
			continue
		}
		actual, err := HashFile(root, record.Path)
		if err != nil {
			failures = append(failures, recordFail("destination_hash_error", record, "%v", err))
			continue
		}
		checked++
		if record.DestinationSHA256 == nil {
			// Structure validation reports the missing hash; do not invent one.
			continue
		}
		if actual != *record.DestinationSHA256 {
			failures = append(failures, recordFail("destination_hash_mismatch", record, "destination hash is %s, manifest records %s", actual, *record.DestinationSHA256))
		}
	}
	return checked, failures
}

// CheckSources verifies every pinned source record against its checkout.
// A source repository without a supplied directory is a failure, never a
// silently skipped record.
func CheckSources(ctx context.Context, git Git, m *Manifest, checkouts map[string]string) []Failure {
	if m == nil {
		return []Failure{{Code: "manifest_missing", Message: "manifest is nil"}}
	}
	var failures []Failure
	for _, record := range m.Files {
		if record.SourceRepository == nil {
			continue
		}
		repository := *record.SourceRepository
		pin, ok := m.Snapshots.Lookup(repository)
		if !ok {
			// ValidateStructure reports the unknown repository.
			continue
		}
		dir, ok := checkouts[repository]
		if !ok || dir == "" {
			failures = append(failures, recordFail("source_checkout_missing", record, "no --source %s=<dir> mapping was supplied", repository))
			continue
		}
		commit := pin
		if record.SourceCommit != nil && ValidGitObjectID(*record.SourceCommit) {
			commit = *record.SourceCommit
		}
		filePath := ""
		if record.SourcePath != nil {
			filePath = *record.SourcePath
		}
		if filePath == "" {
			failures = append(failures, recordFail("source_read_error", record, "source_path is empty"))
			continue
		}
		content, err := ShowFile(ctx, git, dir, commit, filePath)
		if err != nil {
			failures = append(failures, recordFail("source_read_error", record, "%v", err))
		} else if record.SourceSHA256 != nil {
			if actual := SHA256Hex(content); actual != *record.SourceSHA256 {
				failures = append(failures, recordFail("source_sha_mismatch", record, "source bytes hash to %s, manifest records %s", actual, *record.SourceSHA256))
			}
		}
		blob, err := BlobID(ctx, git, dir, commit, filePath)
		if err != nil {
			failures = append(failures, recordFail("source_blob_read_error", record, "%v", err))
		} else if record.SourceGitBlob != nil && blob != *record.SourceGitBlob {
			failures = append(failures, recordFail("source_git_blob_mismatch", record, "source blob is %s, manifest records %s", blob, *record.SourceGitBlob))
		}
	}
	return failures
}
