package access

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestPackageImportBoundaries keeps authorization free of any I/O, DNS, dial,
// secret read or backend dependency. Authorization must happen before those
// effects, not inside this package.
func TestPackageImportBoundaries(t *testing.T) {
	forbidden := []string{
		"os", "io", "io/fs", "net", "net/http", "net/url", "os/exec",
		"os/signal", "time", "database/sql", "crypto", "crypto/tls",
		"github.com/4q4r/sallyport/internal/config",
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
