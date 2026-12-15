package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/rdp"
)

// reporter writes command output and retains the first write failure. A broken
// stdout/stderr cannot be reported anywhere else, so the exit code carries it:
// Main promotes an otherwise-successful action with a failed write to 1.
type reporter struct {
	stdout   io.Writer
	stderr   io.Writer
	writeErr error
}

func newReporter(stdout, stderr io.Writer) *reporter {
	return &reporter{stdout: stdout, stderr: stderr}
}

func (r *reporter) print(w io.Writer, format string, args ...any) {
	if r.writeErr != nil {
		return
	}
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		r.writeErr = err
	}
}

func (r *reporter) out(format string, args ...any) { r.print(r.stdout, format, args...) }

func (r *reporter) text(w io.Writer, text string) {
	if r.writeErr != nil {
		return
	}
	if _, err := io.WriteString(w, text); err != nil {
		r.writeErr = err
	}
}

func (r *reporter) err(format string, args ...any) { r.print(r.stderr, format, args...) }
func (r *reporter) failed() bool                   { return r.writeErr != nil }

// installer is the local OS action surface. Production is backed by the RDP
// package's scheduled-task installer; tests substitute a recording adapter and
// never reach a real scheduler, service manager or install path.
type installer interface {
	Install(context.Context) error
	Uninstall(context.Context) error
}

type dependencies struct {
	newInstaller func(rdp.InstallerOptions) (installer, error)
}

// productionDependencies is a variable so tests can replace the OS-level
// installer for the whole binary: no test run may reach a real scheduler,
// service manager, crontab or install path.
var productionDependencies = func() dependencies {
	return dependencies{
		newInstaller: func(options rdp.InstallerOptions) (installer, error) {
			return rdp.NewAgentInstaller(options)
		},
	}
}

func healthAction(ctx context.Context, args []string, r *reporter) int {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(r.stderr)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		r.err("sallyport health takes no arguments\n")
		return 2
	}
	service, err := rdp.NewService(ctx, rdp.Options{Mode: contract.ProcessMode("serve")}, rdp.Dependencies{})
	if err != nil {
		r.err("sallyport health: %v\n", err)
		return 1
	}
	defer func() {
		if err := service.Close(ctx); err != nil {
			r.err("sallyport health: closing: %v\n", err)
		}
	}()
	info, err := service.Health(ctx)
	if err != nil {
		r.err("sallyport health: %v\n", err)
		return 1
	}
	r.out("version: %s\nplatform: %s\ngeneration: %s\nstate: %s\n",
		info.Version, info.Platform, info.Generation, info.State)
	return 0
}

func installAction(ctx context.Context, args []string, r *reporter, deps dependencies) int {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(r.stderr)
	binary := flags.String("binary", "", "path to the sallyport binary")
	configPath := flags.String("config", "", "path to the configuration file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		r.err("sallyport install takes no positional arguments\n")
		return 2
	}
	if *binary == "" {
		r.err("sallyport install: -binary is required\n")
		return 2
	}
	if *configPath == "" {
		r.err("sallyport install: -config is required\n")
		return 2
	}
	if deps.newInstaller == nil {
		r.err("sallyport install: no installer is configured\n")
		return 1
	}
	target, err := deps.newInstaller(rdp.InstallerOptions{BinaryPath: *binary, ConfigPath: *configPath})
	if err != nil {
		r.err("sallyport install: %v\n", err)
		return 2
	}
	if err := target.Install(ctx); err != nil {
		r.err("sallyport install: %v\n", err)
		return 1
	}
	r.out("installed\n")
	return 0
}

func uninstallAction(ctx context.Context, args []string, r *reporter, deps dependencies) int {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	flags.SetOutput(r.stderr)
	binary := flags.String("binary", "", "path to the sallyport binary")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		r.err("sallyport uninstall takes no positional arguments\n")
		return 2
	}
	path := *binary
	if path == "" {
		executable, err := os.Executable()
		if err != nil {
			r.err("sallyport uninstall: resolving this binary: %v\n", err)
			return 1
		}
		path = executable
	}
	if deps.newInstaller == nil {
		r.err("sallyport uninstall: no installer is configured\n")
		return 1
	}
	target, err := deps.newInstaller(rdp.InstallerOptions{BinaryPath: path})
	if err != nil {
		r.err("sallyport uninstall: %v\n", err)
		return 2
	}
	if err := target.Uninstall(ctx); err != nil {
		r.err("sallyport uninstall: %v\n", err)
		return 1
	}
	r.out("uninstalled\n")
	return 0
}

// trustAction is the explicit local TOFU approval surface. It has no policy
// override: the same configuration and the same access policy decide which
// pending keys exist.
func trustAction(ctx context.Context, args []string, r *reporter) int {
	if len(args) == 0 {
		r.err("usage: sallyport trust pending|approve -config PATH\n")
		return 2
	}
	action := args[0]
	flags := flag.NewFlagSet("trust "+action, flag.ContinueOnError)
	flags.SetOutput(r.stderr)
	configPath := flags.String("config", "", "path to the one configuration file")
	var pendingID, fingerprint *string
	switch action {
	case "pending":
	case "approve":
		pendingID = flags.String("id", "", "pending trust identifier")
		fingerprint = flags.String("fingerprint", "", "SHA256: fingerprint to approve")
	default:
		r.err("sallyport trust: unknown action %q\n", action)
		return 2
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		r.err("sallyport trust takes no positional arguments\n")
		return 2
	}
	if *configPath == "" {
		r.err("sallyport trust: an explicit -config path is required\n")
		return 2
	}
	if action == "approve" && (*pendingID == "" || *fingerprint == "") {
		r.err("sallyport trust approve: -id and -fingerprint are required\n")
		return 2
	}
	return withBackends(ctx, *configPath, r, func(b *backends) int {
		switch action {
		case "pending":
			entries, err := b.ssh.PendingTrust(ctx)
			if err != nil {
				r.err("sallyport trust pending: %v\n", err)
				return 1
			}
			for _, entry := range entries {
				r.out("%s\t%s\t%d\t%s\t%s\n",
					entry.ID, entry.Host, entry.Port, entry.Algorithm, entry.Fingerprint)
			}
			return 0
		default:
			if err := b.ssh.ApproveTrust(ctx, *pendingID, *fingerprint); err != nil {
				r.err("sallyport trust approve: %v\n", err)
				return 1
			}
			r.out("approved\n")
			return 0
		}
	})
}

// withBackends composes the shared process components without an MCP surface,
// runs one local action, and releases every owner within the grace.
func withBackends(ctx context.Context, configPath string, r *reporter, action func(*backends) int) int {
	snapshot, err := config.Load(configPath)
	if err != nil {
		r.err("sallyport: loading the configuration: %v\n", err)
		return 1
	}
	options, err := snapshot.ModeOptions(contract.ProcessMode("agent"), contract.Transport("stdio"))
	if err != nil {
		r.err("sallyport: %v\n", err)
		return 1
	}
	generation, err := newGeneration()
	if err != nil {
		r.err("sallyport: %v\n", err)
		return 1
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	launch := Launch{
		Mode:       contract.ProcessMode("agent"),
		Transport:  contract.Transport("stdio"),
		ConfigPath: configPath,
	}
	b, err := openBackends(life, cancel, snapshot, options, launch, generation, snapshot.Limits())
	if err != nil {
		r.err("sallyport: %v\n", err)
		return 1
	}
	code := action(b)
	grace := snapshot.Limits().Timeouts.ShutdownGrace
	if grace <= 0 {
		grace = 10 * time.Second
	}
	cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), grace)
	defer cleanupCancel()
	if err := b.close(cleanupCtx); err != nil {
		r.err("sallyport: cleanup: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}
