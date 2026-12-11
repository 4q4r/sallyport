package provenance

import (
	"context"
	"fmt"
)

// VerifyOptions controls a verification run.
type VerifyOptions struct {
	// Root is the repository root containing provenance.json.
	Root string
	// Sources maps a snapshot repository name to its local checkout.
	Sources map[string]string
}

// Report is the machine-readable result of a verification run.
type Report struct {
	Pass                   bool              `json:"pass"`
	Tracked                int               `json:"tracked"`
	Records                int               `json:"records"`
	NonSelfRecords         int               `json:"non_self_records"`
	DestinationHashChecked int               `json:"destination_hash_checked"`
	SourceRecords          int               `json:"source_records"`
	ClassCounts            map[string]int    `json:"class_counts"`
	SnapshotPins           map[string]string `json:"snapshot_pins"`
	Notices                []string          `json:"notices"`
	Failures               []Failure         `json:"failures"`
}

func newReport(m *Manifest) *Report {
	report := &Report{
		ClassCounts:  map[string]int{},
		SnapshotPins: map[string]string{},
		Notices:      append([]string(nil), requiredNotices...),
		Failures:     []Failure{},
	}
	if m == nil {
		return report
	}
	report.Records = len(m.Files)
	for _, record := range m.Files {
		report.ClassCounts[string(record.Classification)]++
		if record.Path != SelfRecordPath {
			report.NonSelfRecords++
		}
		if record.SourceRepository != nil {
			report.SourceRecords++
		}
	}
	for repository, pin := range m.Snapshots {
		report.SnapshotPins[repository] = pin
	}
	return report
}

// Verify loads root/provenance.json and runs every verification check.
func Verify(ctx context.Context, git Git, opts VerifyOptions) *Report {
	report := newReport(nil)
	m, err := LoadRoot(opts.Root)
	if err != nil {
		report.Failures = append(report.Failures, Failure{Code: "manifest_load", Message: err.Error()})
		return report
	}
	return VerifyManifest(ctx, git, opts.Root, m, opts.Sources)
}

// VerifyManifest runs every verification check against an already parsed
// manifest. It is used by tests and by the command.
func VerifyManifest(ctx context.Context, git Git, root string, m *Manifest, sources map[string]string) *Report {
	report := newReport(m)
	tracked, checked, repositoryFailures := verifyRepository(ctx, git, root, m)
	report.Tracked = tracked
	report.DestinationHashChecked = checked
	report.Failures = append(report.Failures, repositoryFailures...)
	report.Failures = append(report.Failures, CheckSources(ctx, git, m, sources)...)
	report.Pass = len(report.Failures) == 0
	return report
}

// verifyRepository runs the checks that need only the repository and its
// manifest: structure, tracked path set, notices and destination hashes. It
// returns the tracked file count and the number of hashed non-self files.
func verifyRepository(ctx context.Context, git Git, root string, m *Manifest) (tracked, checked int, failures []Failure) {
	failures = append(failures, ValidateStructure(m)...)

	files, err := TrackedFiles(ctx, git, root)
	if err != nil {
		failures = append(failures, Failure{Code: "tracked_files_error", Message: err.Error()})
	} else {
		tracked = len(files)
		failures = append(failures, ValidatePathSet(m, files)...)
		failures = append(failures, ValidateNotices(files)...)
	}

	checked, hashFailures := CheckDestinationHashes(root, m)
	failures = append(failures, hashFailures...)
	return tracked, checked, failures
}

// Summary returns the compact human-readable count line used by the command.
func (r *Report) Summary() string {
	state := "PASS"
	if !r.Pass {
		state = fmt.Sprintf("FAIL (%d failures)", len(r.Failures))
	}
	return fmt.Sprintf("tracked=%d records=%d non-self=%d destination-hashed=%d sources=%d: %s",
		r.Tracked, r.Records, r.NonSelfRecords, r.DestinationHashChecked, r.SourceRecords, state)
}
