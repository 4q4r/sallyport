package provenance

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RefreshOptions controls the append-only refresh operation.
type RefreshOptions struct {
	// Root is the repository root containing provenance.json.
	Root string
	// Date is the note date in YYYY-MM-DD form.
	Date string
	// Note is the single-line description appended to every changed record.
	Note string
	// DryRun reports changes without writing the manifest.
	DryRun bool
}

// Change is one record whose destination digest changed during refresh.
type Change struct {
	Path      string `json:"path"`
	OldSHA256 string `json:"old_sha256,omitempty"`
	NewSHA256 string `json:"new_sha256"`
}

// RefreshResult is the outcome of a refresh run.
type RefreshResult struct {
	DryRun           bool      `json:"dry_run"`
	Changed          []Change  `json:"changed"`
	SelfNoteAppended bool      `json:"self_note_appended"`
	Saved            bool      `json:"saved"`
	Failures         []Failure `json:"failures,omitempty"`
}

// Refresh appends one dated note to every record whose destination digest no
// longer matches the file, refreshes those digests, appends the same note to
// the self record, and rewrites the manifest canonically. It never deletes a
// record, rewrites an existing note, reorders records or changes a
// classification.
//
// A second refresh with the same date and note is a no-op: nothing changed, so
// nothing is appended and the file is not written.
func Refresh(ctx context.Context, git Git, opts RefreshOptions) (*RefreshResult, error) {
	if git == nil {
		git = ExecGit{}
	}
	if opts.Root == "" {
		return nil, fmt.Errorf("root must not be empty")
	}
	if err := ValidateDate(opts.Date); err != nil {
		return nil, err
	}
	if err := ValidateSingleLineText("note", opts.Note); err != nil {
		return nil, err
	}
	m, err := LoadRoot(opts.Root)
	if err != nil {
		return nil, err
	}
	if failures := ValidateStructure(m); len(failures) > 0 {
		return nil, fmt.Errorf(
			"refusing to refresh: the manifest is not valid (%s); run `provenance verify` for the full report",
			failures[0],
		)
	}
	tracked, err := TrackedFiles(ctx, git, opts.Root)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(m.Files))
	for _, record := range m.Files {
		known[record.Path] = true
	}
	var missing []string
	for _, path := range tracked {
		if !known[path] {
			missing = append(missing, path)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf(
			"refusing to refresh: %d tracked file(s) have no manifest record (%s); register each one with `provenance add --path <path> --classification <class> --reason <text>`",
			len(missing), summarizePaths(missing),
		)
	}

	entry := opts.Date + ": " + opts.Note
	result := &RefreshResult{DryRun: opts.DryRun, Changed: []Change{}}
	for i := range m.Files {
		record := &m.Files[i]
		if record.Path == SelfRecordPath {
			continue
		}
		actual, err := HashFile(opts.Root, record.Path)
		if err != nil {
			return nil, fmt.Errorf("refresh %s: %w", record.Path, err)
		}
		previous := ""
		if record.DestinationSHA256 != nil {
			previous = *record.DestinationSHA256
		}
		if actual == previous {
			continue
		}
		record.Modifications = append(record.Modifications, entry)
		record.DestinationSHA256 = stringPointer(actual)
		result.Changed = append(result.Changed, Change{Path: record.Path, OldSHA256: previous, NewSHA256: actual})
	}
	if len(result.Changed) == 0 {
		// Nothing to write, but refresh still owes the caller the same honest
		// repository-only verdict as a write attempt: a manifest that `verify`
		// rejects must not be reported as in sync just because no destination
		// hash moved. No bytes are written on either outcome.
		_, _, result.Failures = verifyRepository(ctx, git, opts.Root, m)
		return result, nil
	}

	// Refresh must never save bytes that its own post-write verification would
	// reject: an invalid saved manifest fails `verify` and blocks `add` and the
	// next refresh until it is repaired by hand. Build the prospective manifest
	// in memory, including the self note, and run the same repository-only
	// checks `verifyRepository` performs before writing anything or describing
	// a dry run as successful. Source checkouts are not consulted here; they
	// stay outside the refresh contract.
	self := &m.Files[len(m.Files)-1]
	self.Modifications = append(self.Modifications, entry)
	_, _, result.Failures = verifyRepository(ctx, git, opts.Root, m)
	if len(result.Failures) > 0 {
		return result, nil
	}
	if opts.DryRun {
		return result, nil
	}

	result.SelfNoteAppended = true
	if err := SaveRoot(opts.Root, m); err != nil {
		return nil, err
	}
	result.Saved = true
	_, _, result.Failures = verifyRepository(ctx, git, opts.Root, m)
	return result, nil
}

// ValidateDate accepts exactly a real calendar date in YYYY-MM-DD form.
func ValidateDate(date string) error {
	if len(date) != len("2006-01-02") {
		return fmt.Errorf("date %q must be a calendar date in YYYY-MM-DD form (for example 2026-12-10)", date)
	}
	parsed, err := time.Parse("2006-01-02", date)
	if err != nil {
		return fmt.Errorf("date %q is not a calendar date in YYYY-MM-DD form (for example 2026-12-10)", date)
	}
	if parsed.Format("2006-01-02") != date {
		return fmt.Errorf("date %q is not a calendar date in YYYY-MM-DD form (for example 2026-12-10)", date)
	}
	return nil
}

// ValidateSingleLineText rejects empty or multi-line free text so appended
// notes and reasons stay one auditable line.
func ValidateSingleLineText(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			return fmt.Errorf("%s must be a single line without control characters", field)
		}
	}
	return nil
}

func stringPointer(value string) *string {
	return &value
}
