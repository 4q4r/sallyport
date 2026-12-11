// Command sallyport is the minimal local action surface: health, install and
// uninstall. It deliberately carries no server, MCP or configuration parser of
// its own; W11's application composes the real lifecycle from internal/rdp.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/rdp"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "health":
		return health(args[1:])
	case "install":
		return install(args[1:])
	case "uninstall":
		return uninstall(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "sallyport: unknown command %q\n", args[0])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sallyport health | install --binary PATH [--config PATH] | uninstall")
}

func health(args []string) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "sallyport health takes no arguments")
		return 2
	}
	ctx := context.Background()
	service, err := rdp.NewService(ctx, rdp.Options{Mode: contract.ProcessMode("serve")}, rdp.Dependencies{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sallyport health: %v\n", err)
		return 1
	}
	defer func() {
		if err := service.Close(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "sallyport health: closing: %v\n", err)
		}
	}()
	info, err := service.Health(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sallyport health: %v\n", err)
		return 1
	}
	fmt.Printf("version: %s\nplatform: %s\ngeneration: %s\nstate: %s\n",
		info.Version, info.Platform, info.Generation, info.State)
	return 0
}

func install(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	binary := fs.String("binary", "", "path to the sallyport binary")
	config := fs.String("config", "", "optional path to the configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	installer, err := rdp.NewAgentInstaller(rdp.InstallerOptions{BinaryPath: *binary, ConfigPath: *config})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sallyport install: %v\n", err)
		return 2
	}
	if err := installer.Install(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "sallyport install: %v\n", err)
		return 1
	}
	fmt.Println("installed")
	return 0
}

func uninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	installer, err := rdp.NewAgentInstaller(rdp.InstallerOptions{BinaryPath: os.Args[0]})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sallyport uninstall: %v\n", err)
		return 1
	}
	if err := installer.Uninstall(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "sallyport uninstall: %v\n", err)
		return 1
	}
	fmt.Println("uninstalled")
	return 0
}
