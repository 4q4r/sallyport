package config

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestPackageImportBoundaries keeps configuration parsing independent of
// transports, backends and authorization state.
func TestPackageImportBoundaries(t *testing.T) {
	forbidden := []string{
		"net/http", "os/exec", "os/signal",
		"github.com/4q4r/sallyport/internal/access",
		"github.com/4q4r/sallyport/internal/toolargs",
		"github.com/4q4r/sallyport/internal/rdp",
		"github.com/4q4r/sallyport/internal/grdp",
		"github.com/4q4r/sallyport/internal/rdpdr",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			for _, bad := range forbidden {
				if imp == bad {
					t.Errorf("%s imports forbidden package %s", path, imp)
				}
			}
		}
	}
}
