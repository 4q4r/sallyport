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
// to the effect gate onto the position of its receipt-kind argument. Every call
// to one of these is one gate site this guard owns, whether the kind argument
// is a literal or a variable: a variable kind must not become an invisible
// path around the inventory. BeforeEffect is the underlying boundary itself,
// so a direct call to it is a gate site even when no wrapper is involved. The
// other four are package functions whose first argument is the call; the
// BeforeEffect method carries its kind in the first argument.
var gateKindArguments = map[string]int{
	"CheckEffect":  1,
	"applyGate":    1,
	"checkGate":    1,
	"gate":         0,
	"BeforeEffect": 0,
}

// gateSiteDeclaration states where one gate site is observed. sites is the
// number of calls in the enclosing function for that key: two calls of the same
// kind in one function collapse into one key, so the count keeps a silently
// added or removed sibling from hiding behind it.
//
// Exactly one of observer and stateless is set. observer lists the tests that
// capture the candidate this site gates; every name in it must resolve to a
// test defined in rdp, ssh, input or contract, so deleting an observer cannot
// pass as a quiet cleanup. stateless explains why the site mints no candidate
// state and therefore has no observing test: the gate definitions, which only
// forward a caller's kind and candidate, and the local-target path whose DTO
// publishes no state property.
type gateSiteDeclaration struct {
	sites     int
	observer  string
	stateless string
}

// declaredGateSites is the complete inventory of gate sites in internal/rdp,
// internal/ssh and internal/input. A literal-kind site is keyed by its kind; a
// call whose kind travels in a variable is keyed "dynamic" and may only be a
// gate definition or its propagation, never a state-bearing call. Each entry
// declares the number of calls behind its key, and either the tests that
// observe the candidate or the reason the site mints no candidate state. A new
// gate call elsewhere fails the test until it is declared here, a declaration
// whose site disappeared fails as stale, and an observer that names no test
// fails as missing.
var declaredGateSites = map[string]gateSiteDeclaration{
	// internal/input: the staging store gates every transition it owns, and
	// input.applyGate is the package's gate definition around BeforeEffect.
	"internal/input/input.go:applyGate:dynamic": {
		sites:     1,
		stateless: "gate definition: validates the receipt kind/type pair and forwards the caller's kind and candidate to call.BeforeEffect",
	},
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

	// internal/rdp/effects.go defines the gate itself. gateFor builds the
	// caller's check around contract.CheckEffect, and checkGate both fails
	// closed through CheckEffect and forwards to the caller's check. No state
	// is minted here: kind and candidate are parameters, which is exactly why
	// these two sites are dynamic.
	"internal/rdp/effects.go:gateFor:dynamic": {
		sites:     1,
		stateless: "gate definition: forwards the caller's kind and candidate to contract.CheckEffect",
	},
	"internal/rdp/effects.go:checkGate:dynamic": {
		sites:     2,
		stateless: "gate definition: fails closed through contract.CheckEffect and forwards to the caller's check",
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
		sites:     1,
		stateless: "LocalTargetInfo publishes no state property (return path covered by TestOpenLocalTargetGateDenialPublishesNothing)",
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

	// internal/ssh: the manager facade, and ssh.applyGate, the package's gate
	// definition around BeforeEffect.
	"internal/ssh/errors.go:applyGate:dynamic": {
		sites:     1,
		stateless: "gate definition: checks the receipt kind/type pair and forwards the caller's kind and candidate to call.BeforeEffect",
	},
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

// TestEveryGateSiteInRdpSSHInputIsDeclared proves no gate call can reach
// production unobserved in the three packages this guard scans: internal/rdp,
// internal/ssh and internal/input. It parses their production sources and
// collects every call to CheckEffect, applyGate, checkGate, gate or
// BeforeEffect, whatever shape the arguments take, keying a literal kind by
// "<file>:<enclosing func>:<kind>" and a variable kind by
// "<file>:<enclosing func>:dynamic". A dynamic site is permitted only for the
// gate definitions themselves, which carry no candidate state of their own.
//
// The scan deliberately stops at those three packages. internal/output calls
// BeforeEffect directly, but its candidates are contract.Page and
// contract.PageAck, neither of which publishes a state property.
// internal/mcpserver gates through receiptResult, which is a verification
// recorder for an already-built candidate, not a state transition, so neither
// package can hide a state-bearing gate site. This guard makes no claim about
// any package outside the three it scans.
func TestEveryGateSiteInRdpSSHInputIsDeclared(t *testing.T) {
	actual := gateSites(t)
	if len(actual) == 0 {
		t.Fatal("no gate site was parsed out of rdp, ssh and input")
	}

	var undeclared, stale []string
	for site, count := range actual {
		declaration, ok := declaredGateSites[site]
		switch {
		case !ok:
			undeclared = append(undeclared, site)
		case declaration.sites != count:
			t.Errorf("gate site %q has %d call site(s), declared %d",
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

// TestDeclaredGateSitesNameTheirObserver resolves every declaration to a real
// test. An entry may not be a bare count, and an observer name that no test
// file defines fails: a declaration is only as good as the test it points at.
func TestDeclaredGateSitesNameTheirObserver(t *testing.T) {
	tests := observerTests(t)
	sites := make([]string, 0, len(declaredGateSites))
	for site := range declaredGateSites {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		declaration := declaredGateSites[site]
		if declaration.sites < 1 {
			t.Errorf("declared gate site %q declares %d call site(s)", site, declaration.sites)
		}
		observer := strings.TrimSpace(declaration.observer)
		stateless := strings.TrimSpace(declaration.stateless)
		switch {
		case observer != "" && stateless != "":
			t.Errorf("declared gate site %q has both an observer and a stateless reason: keep exactly one", site)
		case observer == "" && stateless == "":
			t.Errorf("declared gate site %q names no observer test and gives no stateless reason", site)
		case observer != "":
			names := observerTestNames(observer)
			if len(names) == 0 {
				t.Errorf("declared gate site %q names no observer test: give the test that captures its candidate", site)
			}
			for _, name := range names {
				if _, ok := tests[name]; !ok {
					t.Errorf("declared gate site %q names observer test %q, which no test file in rdp, ssh, input or contract defines", site, name)
				}
			}
		}
	}
}

// observerTestNames extracts every Test function name mentioned in an observer
// description, ignoring the surrounding prose.
func observerTestNames(observer string) []string {
	fields := strings.FieldsFunc(observer, func(r rune) bool {
		return r != '_' &&
			(r < 'a' || r > 'z') &&
			(r < 'A' || r > 'Z') &&
			(r < '0' || r > '9')
	})
	var names []string
	for _, field := range fields {
		if strings.HasPrefix(field, "Test") && len(field) > len("Test") {
			names = append(names, field)
		}
	}
	return names
}

// observerTests returns every Test function defined in the test files of the
// scanned packages plus this package, keyed by name and valued by its directory
// so a failure can point at where the name was expected to live.
func observerTests(t *testing.T) map[string]string {
	t.Helper()
	tests := map[string]string{}
	for _, pkg := range []string{"../rdp", "../ssh", "../input", "."} {
		entries, err := os.ReadDir(pkg)
		if err != nil {
			t.Fatalf("read the %s tests: %v", pkg, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
				continue
			}
			path := filepath.Join(pkg, name)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
					continue
				}
				tests[fn.Name.Name] = pkg
			}
		}
	}
	if len(tests) == 0 {
		t.Fatal("no Test function was parsed out of rdp, ssh, input or contract")
	}
	return tests
}

// gateSites returns the number of gate calls per key: the literal kind when the
// receipt-kind argument is a string literal, "dynamic" otherwise.
func gateSites(t *testing.T) map[string]int {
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
					if !known {
						return true
					}
					kind := "dynamic"
					if index < len(call.Args) {
						if literal, ok := call.Args[index].(*ast.BasicLit); ok && literal.Kind == token.STRING {
							unquoted, err := strconv.Unquote(literal.Value)
							if err != nil {
								t.Errorf("parse the receipt kind in %s: %v", path, err)
								return true
							}
							kind = unquoted
						}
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
