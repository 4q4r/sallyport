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

	xssh "golang.org/x/crypto/ssh"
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

// TestFixtureKeysAreTestOnly proves the SSH fixtures are process-wide runtime
// artifacts: they live outside the repository under the process temp
// directory, hold exactly the five expected private keys, and exist only for
// the in-process tests.
func TestFixtureKeysAreTestOnly(t *testing.T) {
	dir := fixtureKeyPath("")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read fixture directory: %v", err)
	}
	if len(entries) != len(fixtureKeyNames) {
		t.Fatalf("fixture directory has %d entries, want %d", len(entries), len(fixtureKeyNames))
	}
	expected := make(map[string]bool, len(fixtureKeyNames))
	for _, name := range fixtureKeyNames {
		expected[name] = true
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("unexpected directory %s in fixtures", entry.Name())
		}
		if !expected[entry.Name()] {
			t.Fatalf("unexpected fixture %s", entry.Name())
		}
	}
	for _, name := range fixtureKeyNames {
		path := fixtureKeyPath(name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat fixture %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("fixture %s mode = %o, want 600", name, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read fixture %s: %v", name, err)
		}
		if name == "client_ed25519_passphrase" {
			if _, err := xssh.ParsePrivateKeyWithPassphrase(data, []byte(fixturePassphrase)); err != nil {
				t.Fatalf("fixture %s does not parse with its passphrase: %v", name, err)
			}
			if _, err := xssh.ParsePrivateKey(data); err == nil {
				t.Fatalf("fixture %s parsed without its passphrase", name)
			}
			continue
		}
		signer, err := xssh.ParsePrivateKey(data)
		if err != nil {
			t.Fatalf("fixture %s does not parse as a private key: %v", name, err)
		}
		if signer.PublicKey().Type() != xssh.KeyAlgoED25519 {
			t.Fatalf("fixture %s type = %s, want %s", name, signer.PublicKey().Type(), xssh.KeyAlgoED25519)
		}
	}
	tmp := filepath.Clean(os.TempDir())
	rel, err := filepath.Rel(tmp, dir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		t.Fatalf("fixture directory %q is not under the process temp directory %q", dir, tmp)
	}
	if _, err := os.Stat(filepath.Join("..", "..", "testdata", "ssh")); err == nil {
		t.Fatal("legacy committed fixture directory testdata/ssh still exists")
	}
}
