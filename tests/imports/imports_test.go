package importstest

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/4q4r/sallyport"

// allowed records the reviewed direction of internal imports. Every internal
// package must be listed here; a new package fails until its edge is reviewed
// and recorded, so the table cannot silently rot into "anything goes".
var allowed = map[string]map[string]bool{
	"internal/contract":    {},
	"internal/toolargs":    {"internal/contract": true},
	"internal/config":      {"internal/contract": true},
	"internal/access":      {"internal/contract": true},
	"internal/privatefs":   {"internal/contract": true},
	"internal/diagnostics": {"internal/contract": true},
	"internal/credential":  {"internal/contract": true},
	"internal/input":       {"internal/contract": true},
	"internal/output":      {"internal/contract": true},
	"internal/provenance":  {},
	"internal/ssh":         {"internal/contract": true, "internal/toolargs": true},
	"internal/rdp": {
		"internal/contract":            true,
		"internal/toolargs":            true,
		"internal/rdpdr":               true,
		"internal/grdp":                true,
		"internal/grdp/core":           true,
		"internal/grdp/plugin/cliprdr": true,
		"internal/grdp/plugin/drdynvc": true,
		"internal/grdp/protocol/pdu":   true,
	},
	"internal/rdpdr": {
		"internal/grdp/core":   true,
		"internal/grdp/plugin": true,
	},
	"internal/mcpserver": {"internal/contract": true, "internal/toolargs": true},
	"internal/app": {
		"internal/access":      true,
		"internal/config":      true,
		"internal/contract":    true,
		"internal/credential":  true,
		"internal/diagnostics": true,
		"internal/input":       true,
		"internal/mcpserver":   true,
		"internal/output":      true,
		"internal/privatefs":   true,
		"internal/rdp":         true,
		"internal/ssh":         true,
		"internal/toolargs":    true,
	},
	"cmd/sallyport":  {"internal/app": true},
	"cmd/provenance": {"internal/provenance": true},
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(dir, "..", ".."))
}

// TestInternalImportDirection parses every internal and cmd package and fails
// on any internal edge that is not in the reviewed table, on any import of a
// cmd package, and on any package absent from the table.
func TestInternalImportDirection(t *testing.T) {
	root := moduleRoot(t)
	for _, top := range []string{"internal", "cmd"} {
		base := filepath.Join(root, top)
		err := filepath.WalkDir(base, func(file string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				if entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(entry.Name(), ".go") {
				return nil
			}
			testFile := strings.HasSuffix(entry.Name(), "_test.go")
			rel, err := filepath.Rel(root, filepath.Dir(file))
			if err != nil {
				return err
			}
			pkg := filepath.ToSlash(rel)
			if pkg == top {
				return nil
			}
			if !isGrdp(pkg) {
				if _, ok := allowed[pkg]; !ok {
					t.Errorf("%s: package is missing from the reviewed import-direction table", pkg)
					return nil
				}
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, spec := range parsed.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if !strings.HasPrefix(imported, module+"/") {
					continue
				}
				target := strings.TrimPrefix(imported, module+"/")
				// Test files may assemble fixtures across packages; the
				// production direction is what this table governs. A cmd
				// import stays forbidden everywhere.
				if testFile && !strings.HasPrefix(target, "cmd/") {
					continue
				}
				if !allowedImport(pkg, target) {
					t.Errorf("%s: %s imports %s, which the reviewed direction does not allow", file, pkg, target)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", base, err)
		}
	}
}

func isGrdp(pkg string) bool {
	return pkg == "internal/grdp" || strings.HasPrefix(pkg, "internal/grdp/")
}

func allowedImport(pkg, target string) bool {
	if strings.HasPrefix(target, "cmd/") {
		return false
	}
	// The imported grdp protocol tree is self-contained: it may only reach
	// itself, and no other package may see anything below it.
	if isGrdp(pkg) {
		return isGrdp(target)
	}
	if isGrdp(target) {
		return allowed[pkg][target]
	}
	return allowed[pkg][target]
}

// TestImportTableCoversDirectories proves the table and the tree agree in the
// other direction too: no stale entry may outlive its package.
func TestImportTableCoversDirectories(t *testing.T) {
	root := moduleRoot(t)
	seen := make(map[string]bool)
	for _, top := range []string{"internal", "cmd"} {
		base := filepath.Join(root, top)
		err := filepath.WalkDir(base, func(file string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() {
				return nil
			}
			if entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			rel, err := filepath.Rel(root, file)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel != top && hasGoFiles(t, file) {
				seen[rel] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walking %s: %v", base, err)
		}
	}
	for pkg := range allowed {
		if !seen[pkg] {
			t.Errorf("import-direction table still lists %s, but no package exists there", path.Clean(pkg))
		}
	}
	for pkg := range seen {
		if isGrdp(pkg) {
			continue
		}
		if _, ok := allowed[pkg]; !ok {
			t.Errorf("package %s has no reviewed import-direction entry", pkg)
		}
	}
}

func hasGoFiles(t *testing.T, dir string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
			return true
		}
	}
	return false
}
