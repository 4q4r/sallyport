// Command sallyport is the executable entrypoint for the retained RDP
// controller, agent and standalone server implementation in internal/rdp.
package main

import (
	"os"

	"github.com/4q4r/sallyport/internal/rdp"
)

func main() {
	os.Exit(rdp.Main(os.Args[1:]))
}
