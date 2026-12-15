package contract

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// gateKindArguments maps every callee that presents a state-bearing candidate
// to the effect gate onto the position of its receipt-kind argument. A call to
// one of these with a string literal is one gate site this guard owns.
var gateKindArguments = map[string]int{
	"CheckEffect": 1,
	"applyGate":   1,
	"checkGate":   1,
	"gate":        0,
}

// gateSiteDeclaration states where one literal-kind gate site is observed.
// sites is the number of literal-kind calls in the enclosing function for that
// kind: two calls of the same kind in one function collapse into one key, so
// the count keeps a silently added or removed sibling from hiding behind it.
type gateSiteDeclaration struct {
	sites    int
	observer string
}

// declaredGateSites is the complete inventory of literal-kind gate sites in
// internal/rdp, internal/ssh and internal/input. Every entry names the test
// that observes the candidate, or the reason the candidate carries no state.
// A new literal-kind gate call elsewhere fails the test until it is declared
// here, and a declaration whose site disappeared fails as stale.
var declaredGateSites = map[string]gateSiteDeclaration{
	// internal/input: the staging store gates every transition it owns.
	"internal/input/input.go:Store.Abort:upload_abort": {
		sites: 2,
		observer: "ssh TestCommandUploadProjectionsPublishContractStates (cancelled and terminal echoes); " +
			"rdp TestLocalUploadProjectionsPublishContractStates (local abort and terminal echo)",
	},
	"internal/input/input.go:Store.Begin:upload_begin": {
		sites:    1,
		observer: "ssh TestCommandUploadProjectionsPublishContractStates; rdp TestLocalUploadProjectionsPublishContractStates",
	},
	"internal/input/input.go:Store.Chunk:upload_chunk": {
		sites:    1,
		observer: "ssh TestCommandUploadProjectionsPublishContractStates; rdp TestLocalUploadProjectionsPublishContractStates",
	},
	"internal/input/input.go:Store.Commit:upload_commit": {
		sites: 5,
		observer: "ssh TestCommandUploadProjectionsPublishContractStates (ready echo, destination, integrity failure, terminal echo) " +
			"and rdp TestLocalUploadProjectionsPublishContractStates (destination, terminal echo, expired)",
	},

	// internal/rdp: the facade and its session/operation/task/upload machines.
	"internal/rdp/controller_session.go:rdpSession.reconnect:connection": {
		sites:    1,
		observer: "rdp TestReconnectGateCandidatePublishesContractStates",
	},
	"internal/rdp/operations.go:Service.admitOperation:operation": {
		sites:    1,
		observer: "rdp TestManagedFileReadPublishesContractStates",
	},
	"internal/rdp/operations.go:managedOperation.cancelIfActive:cancel": {
		sites:    1,
		observer: "rdp TestManagedCancelOperationPublishesContractStates",
	},
	"internal/rdp/service.go:Service.CloseConnection:connection": {
		sites:    1,
		observer: "rdp TestConnectionProjectionsPublishContractStates",
	},
	"internal/rdp/service.go:Service.Connect:connection": {
		sites:    1,
		observer: "rdp TestConnectionProjectionsPublishContractStates",
	},
	"internal/rdp/service.go:Service.OpenLocalTarget:local_target": {
		sites:    1,
		observer: "stateless: LocalTargetInfo publishes no state property (return path covered by TestOpenLocalTargetGateDenialPublishesNothing)",
	},
	"internal/rdp/tasks.go:taskManager.admit:task": {
		sites:    1,
		observer: "rdp TestManagedFileReadPublishesContractStates; rdp TestManagedTaskCancelPublishesContractStates",
	},
	"internal/rdp/tasks.go:taskManager.cancelTask:cancel": {
		sites:    1,
		observer: "rdp TestManagedTaskCancelPublishesContractStates",
	},
	"internal/rdp/uploads.go:Service.AbortUpload:upload_abort": {
		sites:    2,
		observer: "rdp TestManagedWireUploadProjectionsPublishContractStates (wire) and TestLocalUploadProjectionsPublishContractStates (local)",
	},
	"internal/rdp/uploads.go:Service.BeginUpload:upload_begin": {
		sites:    2,
		observer: "rdp TestManagedWireUploadProjectionsPublishContractStates (wire) and TestLocalUploadProjectionsPublishContractStates (local)",
	},
	"internal/rdp/uploads.go:Service.CommitUpload:upload_commit": {
		sites:    2,
		observer: "rdp TestManagedWireUploadProjectionsPublishContractStates (wire) and TestLocalUploadProjectionsPublishContractStates (local)",
	},
	"internal/rdp/uploads.go:Service.UploadChunk:upload_chunk": {
		sites:    2,
		observer: "rdp TestManagedWireUploadProjectionsPublishContractStates (wire) and TestLocalUploadProjectionsPublishContractStates (local)",
	},

	// internal/ssh: the manager facade.
	"internal/ssh/execute.go:Manager.CancelJob:cancel": {
		sites:    1,
		observer: "ssh TestJobAndCancelReceiptsPublishContractStates",
	},
	"internal/ssh/execute.go:Manager.Execute:job": {
		sites:    1,
		observer: "ssh TestEffectGateCandidatesPublishContractStates",
	},
	"internal/ssh/manager.go:Manager.CloseConnection:connection": {
		sites:    1,
		observer: "ssh TestConnectionProjectionsPublishContractStates",
	},
	"internal/ssh/manager.go:Manager.Connect:connection": {
		sites:    1,
		observer: "ssh TestEffectGateCandidatesPublishContractStates",
	},
	"internal/ssh/manager.go:Manager.Reconnect:connection": {
		sites:    1,
		observer: "ssh TestEffectGateCandidatesPublishContractStates",
	},
	"internal/ssh/manager.go:Manager.Resume:resume": {
		sites:    1,
		observer: "ssh TestEffectGateCandidatesPublishContractStates",
	},
}

// TestEveryLiteralKindGateSiteIsDeclared proves no state-bearing gate call can
// reach production unobserved. It parses the production sources of the three
// packages that gate candidates, collects every call to CheckEffect, applyGate,
// checkGate or gate whose receipt-kind argument is a string literal, and keys
// each by "<file>:<enclosing func>:<kind>". A call whose kind travels in a
// variable (the gate definitions themselves and gateFor's propagation) is not a
// site: it carries no candidate state of its own.
func TestEveryLiteralKindGateSiteIsDeclared(t *testing.T) {
	actual := literalKindGateSites(t)
	if len(actual) == 0 {
		t.Fatal("no literal-kind gate site was parsed out of rdp, ssh and input")
	}

	var undeclared, stale []string
	for site, count := range actual {
		declaration, ok := declaredGateSites[site]
		switch {
		case !ok:
			undeclared = append(undeclared, site)
		case declaration.sites != count:
			t.Errorf("gate site %q has %d literal-kind call site(s), declared %d",
				site, count, declaration.sites)
		}
	}
	for site := range declaredGateSites {
		if _, ok := actual[site]; !ok {
			stale = append(stale, site)
		}
	}
	sort.Strings(undeclared)
	sort.Strings(stale)
	for _, site := range undeclared {
		t.Errorf("gate site %q is not declared in declaredGateSites: add it with the test that observes its candidate", site)
	}
	for _, site := range stale {
		t.Errorf("declared gate site %q no longer exists in production code: remove or correct the declaration", site)
	}
}

// TestDeclaredGateSitesNameTheirObserver keeps the declaration map honest: an
// entry may not be a bare count.
func TestDeclaredGateSitesNameTheirObserver(t *testing.T) {
	for site, declaration := range declaredGateSites {
		if strings.TrimSpace(declaration.observer) == "" {
			t.Errorf("declared gate site %q names no observer", site)
		}
		if declaration.sites < 1 {
			t.Errorf("declared gate site %q declares %d call site(s)", site, declaration.sites)
		}
	}
}

// literalKindGateSites returns the number of literal-kind gate calls per
// "<file>:<enclosing func>:<kind>" key.
func literalKindGateSites(t *testing.T) map[string]int {
	t.Helper()
	sites := map[string]int{}
	for _, pkg := range []string{"../rdp", "../ssh", "../input"} {
		entries, err := os.ReadDir(pkg)
		if err != nil {
			t.Fatalf("read the %s sources: %v", pkg, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(pkg, name)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				owner := gateEnclosingFunc(fn)
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					index, known := gateKindArgument(call.Fun)
					if !known || len(call.Args) <= index {
						return true
					}
					literal, ok := call.Args[index].(*ast.BasicLit)
					if !ok || literal.Kind != token.STRING {
						return true
					}
					kind, err := strconv.Unquote(literal.Value)
					if err != nil {
						t.Errorf("parse the receipt kind in %s: %v", path, err)
						return true
					}
					file := "internal/" + strings.TrimPrefix(filepath.ToSlash(path), "../")
					sites[file+":"+owner+":"+kind]++
					return true
				})
			}
		}
	}
	return sites
}

// gateKindArgument reports the receipt-kind argument index when the callee is
// one of the gate functions.
func gateKindArgument(fun ast.Expr) (int, bool) {
	var name string
	switch typed := fun.(type) {
	case *ast.Ident:
		name = typed.Name
	case *ast.SelectorExpr:
		name = typed.Sel.Name
	default:
		return 0, false
	}
	index, ok := gateKindArguments[name]
	return index, ok
}

// gateEnclosingFunc names the function a site belongs to, with its receiver
// type when it has one.
func gateEnclosingFunc(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	switch typed := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if ident, ok := typed.X.(*ast.Ident); ok {
			return ident.Name + "." + fn.Name.Name
		}
	case *ast.Ident:
		return typed.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}
