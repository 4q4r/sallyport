// Command provenance verifies and maintains the repository provenance
// manifest described in provenance.json.
package main

import (
	"os"

	"github.com/4q4r/sallyport/internal/provenance"
)

func main() {
	os.Exit(provenance.Main(os.Args[1:], os.Stdout, os.Stderr))
}
