package provenance

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// AddOptions controls registering one tracked file in the manifest.
type AddOptions struct {
	// Root is the repository root containing provenance.json.
	Root string
	// Path is the repository-relative path of the tracked file.
	Path string
	// Classification is the provenance class of the file.
	Classification Classification
	// Reason is the factual one-line reason for the record.
	Reason string

	// SourceRepository names the snapshot repository for imported records.
	SourceRepository string
	// SourceDir is the local checkout used to derive commit, digest and blob.
	SourceDir string
	// SourcePath is the file path inside the snapshot repository.
	SourcePath string
	// SourceURL is the upstream repository URL.
	SourceURL string
	// LicenseBasis is the upstream license and attribution basis.
	LicenseBasis string
}

// AddResult is the outcome of a successful add.
type AddResult struct {
	Record  FileRecord `json:"record"`
	Records int        `json:"records"`
}

// Add registers one tracked file that has no record yet. Imported records
// derive source_commit from the snapshot pin, source_sha256 from
// `git show <commit>:<source-path>` and source_git_blob from
// `git rev-parse <commit>:<source-path>`; nothing about the source is taken on
// trust from the caller.
func Add(ctx context.Context, git Git, opts AddOptions) (*AddResult, error) {
	if git == nil {
		git = ExecGit{}
	}
	if opts.Root == "" {
		return nil, fmt.Errorf("root must not be empty")
	}
	if err := ValidateRelativePath(opts.Path); err != nil {
		return nil, fmt.Errorf("refusing to register: %w", err)
	}
	if !opts.Classification.Valid() {
		return nil, fmt.Errorf(
			"classification %q is not supported; use new, imported-verbatim or imported-modified",
			opts.Classification,
		)
	}
	if err := ValidateSingleLineText("reason", opts.Reason); err != nil {
		return nil, err
	}

	m, err := LoadRoot(opts.Root)
	if err != nil {
		return nil, err
	}
	if failures := ValidateStructure(m); len(failures) > 0 {
		return nil, fmt.Errorf(
			"refusing to register %s: the manifest is not valid (%s); run `provenance verify` for the full report",
			opts.Path, failures[0],
		)
	}

	tracked, err := TrackedFiles(ctx, git, opts.Root)
	if err != nil {
		return nil, err
	}
	trackedSet := make(map[string]bool, len(tracked))
	for _, path := range tracked {
		trackedSet[path] = true
	}
	if !trackedSet[opts.Path] {
		return nil, fmt.Errorf(
			"refusing to register %s: the file is not tracked by git; run `git add %s` first",
			opts.Path, opts.Path,
		)
	}
	for _, record := range m.Files {
		if record.Path == opts.Path {
			return nil, fmt.Errorf(
				"refusing to register %s: a manifest record already exists with classification %q",
				opts.Path, record.Classification,
			)
		}
	}

	info, err := StatFile(opts.Root, opts.Path)
	if err != nil {
		return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("refusing to register %s: path is a directory, not a file", opts.Path)
	}
	destination, err := HashFile(opts.Root, opts.Path)
	if err != nil {
		return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
	}

	record := FileRecord{
		Path:              opts.Path,
		Classification:    opts.Classification,
		Modifications:     []string{},
		Reason:            opts.Reason,
		DestinationSHA256: stringPointer(destination),
	}

	if opts.Classification == ClassNew {
		if fields := requestedSourceFields(opts); len(fields) > 0 {
			return nil, fmt.Errorf(
				"refusing to register %s: new records take no source fields, but %s was supplied",
				opts.Path, strings.Join(fields, ", "),
			)
		}
	} else {
		missing := missingAddSourceFields(opts)
		if len(missing) > 0 {
			return nil, fmt.Errorf(
				"refusing to register %s: %s records require %s",
				opts.Path, opts.Classification, strings.Join(missing, ", "),
			)
		}
		if err := ValidateRelativePath(opts.SourcePath); err != nil {
			return nil, fmt.Errorf("refusing to register %s: source path: %w", opts.Path, err)
		}
		if err := validateSourceURL(opts.SourceURL); err != nil {
			return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
		}
		if err := ValidateSingleLineText("license basis", opts.LicenseBasis); err != nil {
			return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
		}
		pin, ok := m.Snapshots.Lookup(opts.SourceRepository)
		if !ok {
			return nil, fmt.Errorf(
				"refusing to register %s: snapshots has no pin for source repository %q; add the pinned commit to snapshots first",
				opts.Path, opts.SourceRepository,
			)
		}
		if err := VerifyCommit(ctx, git, opts.SourceDir, pin); err != nil {
			return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
		}
		content, err := ShowFile(ctx, git, opts.SourceDir, pin, opts.SourcePath)
		if err != nil {
			return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
		}
		sourceSHA := SHA256Hex(content)
		// The class is a claim about the bytes, so refuse a class that the
		// source and destination digests contradict instead of writing a
		// record that verify will later reject.
		switch opts.Classification {
		case ClassImportedVerbatim:
			if sourceSHA != destination {
				return nil, fmt.Errorf(
					"refusing to register %s: classification imported-verbatim requires identical source and destination content, but source_sha256 %s differs from destination_sha256 %s; use --classification imported-modified if the file changed",
					opts.Path, sourceSHA, destination,
				)
			}
		case ClassImportedModified:
			if sourceSHA == destination {
				return nil, fmt.Errorf(
					"refusing to register %s: classification imported-modified requires changed content, but source and destination both hash to %s; use --classification imported-verbatim for an unchanged copy",
					opts.Path, sourceSHA,
				)
			}
		}
		blob, err := BlobID(ctx, git, opts.SourceDir, pin, opts.SourcePath)
		if err != nil {
			return nil, fmt.Errorf("refusing to register %s: %w", opts.Path, err)
		}
		record.SourceRepository = stringPointer(opts.SourceRepository)
		record.SourceCommit = stringPointer(pin)
		record.SourcePath = stringPointer(opts.SourcePath)
		record.SourceSHA256 = stringPointer(sourceSHA)
		record.SourceURL = stringPointer(opts.SourceURL)
		record.SourceGitBlob = stringPointer(blob)
		record.LicenseBasis = stringPointer(opts.LicenseBasis)
	}

	// Insert in sorted position and keep the self record last. ValidateStructure
	// above proved the existing non-self records are sorted, so sorting the
	// complete set only places the new record.
	self := m.Files[len(m.Files)-1]
	nonSelf := append([]FileRecord(nil), m.Files[:len(m.Files)-1]...)
	nonSelf = append(nonSelf, record)
	sort.Slice(nonSelf, func(i, j int) bool { return nonSelf[i].Path < nonSelf[j].Path })
	m.Files = append(nonSelf, self)
	if failures := ValidateStructure(m); len(failures) > 0 {
		return nil, fmt.Errorf("refusing to register %s: %s", opts.Path, failures[0])
	}

	if err := SaveRoot(opts.Root, m); err != nil {
		return nil, err
	}
	return &AddResult{Record: record, Records: len(m.Files)}, nil
}

func requestedSourceFields(opts AddOptions) []string {
	var fields []string
	if opts.SourceRepository != "" || opts.SourceDir != "" {
		fields = append(fields, "--source")
	}
	if opts.SourcePath != "" {
		fields = append(fields, "--source-path")
	}
	if opts.SourceURL != "" {
		fields = append(fields, "--source-url")
	}
	if opts.LicenseBasis != "" {
		fields = append(fields, "--license-basis")
	}
	return fields
}

func missingAddSourceFields(opts AddOptions) []string {
	var missing []string
	if opts.SourceRepository == "" || opts.SourceDir == "" {
		missing = append(missing, "--source")
	}
	if opts.SourcePath == "" {
		missing = append(missing, "--source-path")
	}
	if opts.SourceURL == "" {
		missing = append(missing, "--source-url")
	}
	if opts.LicenseBasis == "" {
		missing = append(missing, "--license-basis")
	}
	return missing
}

func validateSourceURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("source URL %q is not an http(s) URL", value)
	}
	return nil
}
