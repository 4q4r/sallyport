package toolargs

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPackageImportBoundaries(t *testing.T) {
	for _, pkg := range []string{"contract", "toolargs"} {
		files, err := filepath.Glob(filepath.Join("..", pkg, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, data, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, spec := range file.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if pkg == "toolargs" && imp == "github.com/4q4r/sallyport/internal/contract" {
					continue
				}
				first, _, _ := strings.Cut(imp, "/")
				if strings.ContainsAny(first, ".-") || imp == "C" {
					t.Errorf("%s imports forbidden %s", path, imp)
				}
			}
		}
	}
}
