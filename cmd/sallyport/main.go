// Command sallyport is the unified application: one executable serves the
// integrated controller and the standalone agent, and exposes the explicit
// health, install, uninstall and local trust actions.
package main

import (
	"context"
	"os"

	"github.com/4q4r/sallyport/internal/app"
)

func main() {
	os.Exit(app.Main(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
