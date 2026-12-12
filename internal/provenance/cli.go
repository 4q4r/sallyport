package provenance

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Exit codes are part of the command contract: scripts branch on them.
const (
	// ExitOK means the requested operation succeeded and every check passed.
	ExitOK = 0
	// ExitFailure means verification failed or the operation was refused.
	ExitFailure = 1
	// ExitUsage means the command line itself was invalid.
	ExitUsage = 2
)

const rootUsage = `provenance — verify and maintain the Sallyport provenance manifest.

Usage:
  provenance <command> [flags]

Commands:
  verify    Check provenance.json against the tracked tree and pinned sources
  refresh   Refresh changed destination hashes and append one dated note
  add       Register one tracked file that has no manifest record yet

Run "provenance <command> --help" for flags and examples.
Run "provenance verify --help" for the exact full-gate invocation.

Exit codes:
  0  success
  1  verification or operation failure
  2  usage error
`

const verifyUsage = `provenance verify — check provenance.json against the tracked tree and pinned sources.

Every imported record is checked against its checkout at the pinned snapshot
commit. A source repository with no --source mapping is a failure, never a skip.

Usage:
  provenance verify [--root DIR] [--source REPO=DIR ...] [--json]

Flags:
  --root DIR          repository root containing provenance.json (default: cwd)
  --source REPO=DIR   local checkout of the REPO snapshot at its pinned commit
                      (repeatable; required for every imported record)
  --json              emit the machine-readable report on stdout

Checks:
  schema_version, hash_algorithm and snapshot pins
  duplicate paths, sorted non-self records, self record last with a null hash
  tracked files and manifest records match exactly, in both directions
  required notices are tracked (LICENSE, NOTICE, internal/grdp/LICENSE)
  W1 shared-contract paths (internal/contract/, internal/toolargs/,
  testdata/contracts/) are classified new
  destination_sha256 matches every non-self file
  source_commit equals the snapshot pin; source_sha256 and source_git_blob
  match the bytes and object id at <commit>:<source_path>

Exit codes:
  0  every check passed
  1  verification failed
  2  usage error

Examples:
  provenance verify --source win-rdp-mcp=../win-rdp-mcp --source ssh-mcp=../ssh-mcp
  provenance verify --root . --json | jq '.pass, .tracked, .records'
`

const refreshUsage = `provenance refresh — record destination changes with one dated note, append-only.

Each changed record gets "<date>: <note>" appended to modifications and a
refreshed destination_sha256. The self record receives the same note. Existing
notes are never rewritten, removed or reordered, and records are never deleted
or reclassified. A second refresh with the same date and note is a no-op.

Usage:
  provenance refresh --date YYYY-MM-DD --note TEXT [--root DIR] [--dry-run] [--json]

Flags:
  --date YYYY-MM-DD   date recorded on the appended note (required)
  --note TEXT         single-line description of the change (required)
  --root DIR          repository root containing provenance.json (default: cwd)
  --dry-run           report changes without writing provenance.json
  --json              emit the result as JSON on stdout

Refuses when:
  a tracked file has no manifest record (register it with "provenance add")
  the manifest is structurally invalid
  --date or --note is missing or malformed

After writing, refresh re-checks structure, the tracked path set and destination
hashes. Source pins are untouched and not re-read; run
"provenance verify --source ..." for the full gate.

Examples:
  provenance refresh --date 2026-12-10 --note "R5: add provenance tool; document the gate."
  provenance refresh --date 2026-12-10 --note "docs: fix a typo" --dry-run
`

const addUsage = `provenance add — register one tracked file that has no manifest record.

Usage:
  provenance add --path PATH --classification CLASS --reason TEXT [flags]

Classifications:
  new                 authored for this repository; takes no source fields
  imported-verbatim   copied unchanged from a pinned snapshot
  imported-modified   imported with local modifications

Flags:
  --path PATH              repository-relative file path (required)
  --classification CLASS   new | imported-verbatim | imported-modified (required)
  --reason TEXT            factual one-line reason for the record (required)
  --root DIR               repository root (default: cwd)
  --source REPO=DIR        snapshot checkout for an imported record (one mapping)
  --source-path PATH       path of the file inside the snapshot (imported only)
  --source-url URL         upstream repository URL (imported only)
  --license-basis TEXT     upstream license and attribution basis (imported only)

For imported files the tool derives source_commit from the snapshots pin,
source_sha256 from "git show <commit>:<source-path>" and source_git_blob from
"git rev-parse <commit>:<source-path>". The destination file must already be
tracked: run "git add PATH" first.

Exit codes:
  0  record registered and manifest saved
  1  refused or failed
  2  usage error

Examples:
  provenance add --path internal/provenance/verify.go --classification new \
      --reason "Provenance manifest verification for the wave gate."
  provenance add --path internal/example.go --classification imported-verbatim \
      --source win-rdp-mcp=../win-rdp-mcp --source-path internal/example.go \
      --source-url https://github.com/stubbedev/win-rdp-mcp --license-basis "MIT"
`

// writeFailure records the first failed report or diagnostic write. Call sites
// do not branch on every fmt return; Main turns a recorded write failure into a
// non-zero exit so lost output never reads as success.
type writeFailure struct {
	writer io.Writer
	err    error
}

func (w *writeFailure) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.writer.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

func (w *writeFailure) record(err error) {
	if err != nil && w.err == nil {
		w.err = err
	}
}

func (w *writeFailure) print(text string) {
	_, err := fmt.Fprint(w, text)
	w.record(err)
}

func (w *writeFailure) printf(format string, args ...any) {
	_, err := fmt.Fprintf(w, format, args...)
	w.record(err)
}

func (w *writeFailure) println(text string) {
	_, err := fmt.Fprintln(w, text)
	w.record(err)
}

// Main runs the provenance command and returns its exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	out := &writeFailure{writer: stdout}
	errOut := &writeFailure{writer: stderr}
	code := run(args, out, errOut)
	if code == ExitOK && (out.err != nil || errOut.err != nil) {
		return ExitFailure
	}
	return code
}

func run(args []string, stdout, stderr *writeFailure) int {
	if len(args) == 0 {
		stdout.print(rootUsage)
		return ExitOK
	}
	ctx := context.Background()
	switch args[0] {
	case "verify":
		return runVerify(ctx, args[1:], stdout, stderr)
	case "refresh":
		return runRefresh(ctx, args[1:], stdout, stderr)
	case "add":
		return runAdd(ctx, args[1:], stdout, stderr)
	case "help", "-h", "--help":
		if len(args) == 1 || isHelpToken(args[1]) {
			stdout.print(rootUsage)
			return ExitOK
		}
		return run([]string{args[1], "--help"}, stdout, stderr)
	default:
		stderr.printf("provenance: unknown command %q\n\n", args[0])
		stderr.print(rootUsage)
		return ExitUsage
	}
}

// isHelpToken reports whether arg requests help rather than naming a
// subcommand. The help branch re-enters run with the next token as its
// command, so a help token in that position must print the root usage
// instead of recursing into the same branch forever.
func isHelpToken(arg string) bool {
	switch arg {
	case "help", "-h", "--help":
		return true
	default:
		return false
	}
}

func runVerify(ctx context.Context, args []string, stdout, stderr *writeFailure) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { stdout.print(verifyUsage) }
	var (
		root    string
		asJSON  bool
		sources sourceMap
	)
	flags.StringVar(&root, "root", "", "repository root containing provenance.json")
	flags.Var(&sources, "source", "source checkout mapping REPO=DIR (repeatable)")
	flags.BoolVar(&asJSON, "json", false, "emit machine-readable JSON")
	if code, done := parseFlags(flags, args, stderr); done {
		return code
	}
	if flags.NArg() > 0 {
		return usageError(stderr, "verify", fmt.Sprintf("unexpected argument %q", flags.Arg(0)))
	}
	resolvedRoot, err := resolveRoot(root)
	if err != nil {
		stderr.printf("provenance verify: %v\n", err)
		return ExitFailure
	}
	checkouts, err := sources.resolve()
	if err != nil {
		stderr.printf("provenance verify: %v\n", err)
		return ExitFailure
	}
	report := Verify(ctx, ExecGit{}, VerifyOptions{Root: resolvedRoot, Sources: checkouts})
	if asJSON {
		if err := writeJSON(stdout, report); err != nil {
			stderr.printf("provenance verify: write JSON: %v\n", err)
			return ExitFailure
		}
	} else {
		stdout.println(report.Summary())
		printCounts(stdout, report)
		for _, failure := range report.Failures {
			stderr.printf("FAIL %s\n", failure)
		}
	}
	if report.Pass {
		return ExitOK
	}
	return ExitFailure
}

func runRefresh(ctx context.Context, args []string, stdout, stderr *writeFailure) int {
	flags := flag.NewFlagSet("refresh", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { stdout.print(refreshUsage) }
	var (
		root   string
		date   string
		note   string
		dryRun bool
		asJSON bool
	)
	flags.StringVar(&root, "root", "", "repository root containing provenance.json")
	flags.StringVar(&date, "date", "", "date recorded on the appended note (YYYY-MM-DD)")
	flags.StringVar(&note, "note", "", "single-line description of the change")
	flags.BoolVar(&dryRun, "dry-run", false, "report changes without writing")
	flags.BoolVar(&asJSON, "json", false, "emit machine-readable JSON")
	if code, done := parseFlags(flags, args, stderr); done {
		return code
	}
	if flags.NArg() > 0 {
		return usageError(stderr, "refresh", fmt.Sprintf("unexpected argument %q", flags.Arg(0)))
	}
	if date == "" {
		return usageError(stderr, "refresh", "missing required --date (YYYY-MM-DD)")
	}
	if note == "" {
		return usageError(stderr, "refresh", "missing required --note")
	}
	if err := ValidateDate(date); err != nil {
		return usageError(stderr, "refresh", err.Error())
	}
	if err := ValidateSingleLineText("note", note); err != nil {
		return usageError(stderr, "refresh", err.Error())
	}
	resolvedRoot, err := resolveRoot(root)
	if err != nil {
		stderr.printf("provenance refresh: %v\n", err)
		return ExitFailure
	}
	result, err := Refresh(ctx, ExecGit{}, RefreshOptions{
		Root:   resolvedRoot,
		Date:   date,
		Note:   note,
		DryRun: dryRun,
	})
	if err != nil {
		stderr.printf("provenance refresh: %v\n", err)
		return ExitFailure
	}
	if asJSON {
		if err := writeJSON(stdout, result); err != nil {
			stderr.printf("provenance refresh: write JSON: %v\n", err)
			return ExitFailure
		}
	} else if len(result.Failures) > 0 {
		if result.Saved {
			stdout.printf("refreshed %d record(s); appended the note to the self record; saved provenance.json\n", len(result.Changed))
		} else if len(result.Changed) == 0 {
			if result.DryRun {
				stderr.println("dry-run: the manifest fails verification; no changes are pending and no files were written")
			} else {
				stderr.println("refresh: the manifest fails verification; no changes were pending and provenance.json is unchanged")
			}
		} else if result.DryRun {
			stderr.println("dry-run: the prospective manifest fails verification; no files written")
		} else {
			stderr.println("refresh: refusing to save: the prospective manifest fails verification; provenance.json is unchanged")
		}
		printChanged(stdout, result.Changed)
		for _, failure := range result.Failures {
			stderr.printf("FAIL %s\n", failure)
		}
	} else {
		switch {
		case len(result.Changed) == 0:
			stdout.println("manifest is in sync; nothing to refresh")
		case result.DryRun:
			stdout.printf("dry-run: would refresh %d record(s) and append the note to the self record; no files written\n", len(result.Changed))
			printChanged(stdout, result.Changed)
		default:
			stdout.printf("refreshed %d record(s); appended the note to the self record; saved provenance.json\n", len(result.Changed))
			printChanged(stdout, result.Changed)
		}
		if result.Saved {
			stdout.println("re-verified: PASS (structure, path set, destination hashes; source pins unchanged)")
		}
	}
	if len(result.Failures) > 0 {
		return ExitFailure
	}
	return ExitOK
}

func runAdd(ctx context.Context, args []string, stdout, stderr *writeFailure) int {
	flags := flag.NewFlagSet("add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { stdout.print(addUsage) }
	var (
		root           string
		path           string
		classification string
		reason         string
		sourcePath     string
		sourceURL      string
		licenseBasis   string
		asJSON         bool
		sources        sourceMap
	)
	flags.StringVar(&root, "root", "", "repository root containing provenance.json")
	flags.StringVar(&path, "path", "", "repository-relative file path")
	flags.StringVar(&classification, "classification", "", "new | imported-verbatim | imported-modified")
	flags.StringVar(&reason, "reason", "", "factual one-line reason for the record")
	flags.Var(&sources, "source", "snapshot checkout REPO=DIR (one mapping for imported records)")
	flags.StringVar(&sourcePath, "source-path", "", "path of the file inside the snapshot")
	flags.StringVar(&sourceURL, "source-url", "", "upstream repository URL")
	flags.StringVar(&licenseBasis, "license-basis", "", "upstream license and attribution basis")
	flags.BoolVar(&asJSON, "json", false, "emit machine-readable JSON")
	if code, done := parseFlags(flags, args, stderr); done {
		return code
	}
	if flags.NArg() > 0 {
		return usageError(stderr, "add", fmt.Sprintf("unexpected argument %q", flags.Arg(0)))
	}
	if path == "" {
		return usageError(stderr, "add", "missing required --path")
	}
	if classification == "" {
		return usageError(stderr, "add", "missing required --classification")
	}
	class := Classification(classification)
	if !class.Valid() {
		return usageError(stderr, "add", fmt.Sprintf("classification %q is not supported; use new, imported-verbatim or imported-modified", classification))
	}
	if reason == "" {
		return usageError(stderr, "add", "missing required --reason")
	}
	if err := ValidateSingleLineText("reason", reason); err != nil {
		return usageError(stderr, "add", err.Error())
	}
	repo, dir, hasSource, err := sources.single()
	if err != nil {
		return usageError(stderr, "add", err.Error())
	}
	if class == ClassNew {
		if hasSource || sourcePath != "" || sourceURL != "" || licenseBasis != "" {
			return usageError(stderr, "add", "new records take no source fields; omit --source, --source-path, --source-url and --license-basis")
		}
	} else {
		if !hasSource {
			return usageError(stderr, "add", fmt.Sprintf("%s records require one --source REPO=DIR mapping", class))
		}
		if sourcePath == "" {
			return usageError(stderr, "add", fmt.Sprintf("%s records require --source-path", class))
		}
		if sourceURL == "" {
			return usageError(stderr, "add", fmt.Sprintf("%s records require --source-url", class))
		}
		if licenseBasis == "" {
			return usageError(stderr, "add", fmt.Sprintf("%s records require --license-basis", class))
		}
	}
	resolvedRoot, err := resolveRoot(root)
	if err != nil {
		stderr.printf("provenance add: %v\n", err)
		return ExitFailure
	}
	if hasSource {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			stderr.printf("provenance add: source checkout for %q is not a directory: %s\n", repo, dir)
			return ExitFailure
		}
	}
	result, err := Add(ctx, ExecGit{}, AddOptions{
		Root:             resolvedRoot,
		Path:             path,
		Classification:   class,
		Reason:           reason,
		SourceRepository: repo,
		SourceDir:        dir,
		SourcePath:       sourcePath,
		SourceURL:        sourceURL,
		LicenseBasis:     licenseBasis,
	})
	if err != nil {
		stderr.printf("provenance add: %v\n", err)
		return ExitFailure
	}
	if asJSON {
		if err := writeJSON(stdout, result); err != nil {
			stderr.printf("provenance add: write JSON: %v\n", err)
			return ExitFailure
		}
	} else {
		stdout.printf("registered %s (%s); %d records total\n", result.Record.Path, result.Record.Classification, result.Records)
		if result.Record.DestinationSHA256 != nil {
			stdout.printf("  destination sha256: %s\n", *result.Record.DestinationSHA256)
		}
		if result.Record.SourceRepository != nil && result.Record.SourceCommit != nil && result.Record.SourcePath != nil {
			stdout.printf("  source: %s@%s %s\n", *result.Record.SourceRepository, *result.Record.SourceCommit, *result.Record.SourcePath)
		}
	}
	return ExitOK
}

func parseFlags(flags *flag.FlagSet, args []string, stderr *writeFailure) (code int, done bool) {
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK, true
		}
		stderr.printf("run \"provenance %s --help\" for usage\n", flags.Name())
		return ExitUsage, true
	}
	return ExitOK, false
}

func usageError(stderr *writeFailure, command, message string) int {
	stderr.printf("provenance %s: %s\n", command, message)
	stderr.printf("run \"provenance %s --help\" for usage\n", command)
	return ExitUsage
}

func resolveRoot(root string) (string, error) {
	if root == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("determine the current directory: %w", err)
		}
		root = cwd
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve root %s: %w", root, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", fmt.Errorf("root directory %s: %w", absolute, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("root %s is not a directory", absolute)
	}
	return absolute, nil
}

// sourceMap collects repeated --source REPO=DIR flags.
type sourceMap struct {
	order []string
	dirs  map[string]string
}

func (s *sourceMap) String() string {
	if s == nil || len(s.dirs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.dirs))
	for _, repository := range s.sorted() {
		parts = append(parts, repository+"="+s.dirs[repository])
	}
	return strings.Join(parts, ",")
}

func (s *sourceMap) Set(value string) error {
	repository, dir, ok := strings.Cut(value, "=")
	if !ok || repository == "" || dir == "" {
		return fmt.Errorf("expected REPO=DIR, got %q", value)
	}
	if s.dirs == nil {
		s.dirs = map[string]string{}
	}
	if _, exists := s.dirs[repository]; exists {
		return fmt.Errorf("source repository %q was supplied more than once", repository)
	}
	s.dirs[repository] = dir
	s.order = append(s.order, repository)
	return nil
}

func (s *sourceMap) sorted() []string {
	repositories := make([]string, 0, len(s.dirs))
	for repository := range s.dirs {
		repositories = append(repositories, repository)
	}
	sort.Strings(repositories)
	return repositories
}

// single returns the only mapping, if any. add records describe exactly one
// source repository.
func (s *sourceMap) single() (repository, dir string, ok bool, err error) {
	if s == nil || len(s.dirs) == 0 {
		return "", "", false, nil
	}
	if len(s.dirs) > 1 {
		return "", "", false, fmt.Errorf("add takes exactly one --source mapping, got %d", len(s.dirs))
	}
	repository = s.sorted()[0]
	return repository, s.dirs[repository], true, nil
}

func (s *sourceMap) resolve() (map[string]string, error) {
	if s == nil || len(s.dirs) == 0 {
		return map[string]string{}, nil
	}
	resolved := make(map[string]string, len(s.dirs))
	for _, repository := range s.sorted() {
		dir := s.dirs[repository]
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("source checkout for %q: %w", repository, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("source checkout for %q is not a directory: %s", repository, dir)
		}
		absolute, err := filepath.Abs(dir)
		if err != nil {
			return nil, fmt.Errorf("source checkout for %q: %w", repository, err)
		}
		resolved[repository] = absolute
	}
	return resolved, nil
}

func printCounts(stdout *writeFailure, report *Report) {
	if len(report.ClassCounts) > 0 {
		keys := make([]string, 0, len(report.ClassCounts))
		for key := range report.ClassCounts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", key, report.ClassCounts[key]))
		}
		stdout.printf("classes: %s\n", strings.Join(parts, " "))
	}
	if len(report.SnapshotPins) > 0 {
		keys := make([]string, 0, len(report.SnapshotPins))
		for key := range report.SnapshotPins {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			parts = append(parts, key+"="+report.SnapshotPins[key])
		}
		stdout.printf("pins: %s\n", strings.Join(parts, " "))
	}
}

func printChanged(stdout *writeFailure, changes []Change) {
	for _, change := range changes {
		stdout.printf("  %s\n", change.Path)
	}
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}
