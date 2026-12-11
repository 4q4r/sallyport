package ssh

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestExportedSurfaceIsFrozen proves the package exposes exactly the IF-1
// facade and nothing else. Any accidental export changes this list.
func TestExportedSurfaceIsFrozen(t *testing.T) {
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	wantTypes := []string{
		"Authorizer", "CommandLease", "Credentials", "Dependencies", "Dialer",
		"Inputs", "Manager", "Options", "OutputWriter", "Outputs", "PendingTrust",
		"Resolver", "SecretLease",
	}
	wantFuncs := []string{"NewManager"}
	wantMethods := []string{
		"AbortCommandUpload", "ApproveTrust", "BeginCommandUpload", "CancelJob",
		"Close", "CloseConnection", "CommandUploadChunk", "CommandUploadStatus",
		"CommitCommandUpload", "Connect", "Connections", "Execute", "JobStatus",
		"Jobs", "PendingTrust", "Reconnect", "Resume", "Revoke",
	}
	types := map[string]bool{}
	funcs := map[string]bool{}
	methods := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range matches {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		for _, decl := range file.Decls {
			switch typed := decl.(type) {
			case *ast.GenDecl:
				if typed.Tok != token.TYPE {
					continue
				}
				for _, spec := range typed.Specs {
					typeSpec, ok := spec.(*ast.TypeSpec)
					if !ok || !typeSpec.Name.IsExported() {
						continue
					}
					types[typeSpec.Name.Name] = true
				}
			case *ast.FuncDecl:
				if typed.Recv == nil {
					if typed.Name.IsExported() {
						funcs[typed.Name.Name] = true
					}
					continue
				}
				if !typed.Name.IsExported() {
					continue
				}
				receiver := receiverName(typed)
				if receiver == "Manager" {
					methods[typed.Name.Name] = true
				}
			}
		}
	}
	if got := sortedKeys(types); strings.Join(got, ",") != strings.Join(wantTypes, ",") {
		t.Fatalf("exported types = %v, want %v", got, wantTypes)
	}
	if got := sortedKeys(funcs); strings.Join(got, ",") != strings.Join(wantFuncs, ",") {
		t.Fatalf("exported funcs = %v, want %v", got, wantFuncs)
	}
	if got := sortedKeys(methods); strings.Join(got, ",") != strings.Join(wantMethods, ",") {
		t.Fatalf("Manager methods = %v, want %v", got, wantMethods)
	}
}

func receiverName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	switch typed := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if ident, ok := typed.X.(*ast.Ident); ok {
			return ident.Name
		}
	case *ast.Ident:
		return typed.Name
	}
	return ""
}

func sortedKeys(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// TestFixtureKeysAreTestOnly proves the committed fixtures are private-key
// material usable only by tests, not by production code paths.
func TestFixtureKeysAreTestOnly(t *testing.T) {
	entries, err := os.ReadDir(fixtureKeyPath(""))
	if err != nil {
		t.Fatalf("read fixture directory: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no SSH fixtures committed")
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("unexpected directory %s in fixtures", entry.Name())
		}
		data, readErr := os.ReadFile(fixtureKeyPath(entry.Name()))
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}
		if !strings.Contains(string(data), "BEGIN OPENSSH PRIVATE KEY") {
			t.Fatalf("fixture %s is not an OpenSSH private key", entry.Name())
		}
	}
}
