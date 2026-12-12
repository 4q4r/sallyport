package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/4q4r/sallyport/internal/contract"
)

// Main is the one executable entrypoint. It selects exactly one process mode
// and transport, one explicit configuration file and, for the RDPVC agent, the
// internal build identity; every other capability is an explicit action.
func Main(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return mainWith(ctx, args, stdin, stdout, stderr, productionDependencies())
}

// mainWith is the injectable form used by tests to exercise real action
// parsing while substituting the OS-level installer.
func mainWith(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, deps dependencies) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil || stdout == nil || stderr == nil {
		return 2
	}
	r := newReporter(stdout, stderr)
	code := dispatch(ctx, args, stdin, r, deps)
	if code == 0 && r.failed() {
		return 1
	}
	return code
}

func dispatch(ctx context.Context, args []string, stdin io.Reader, r *reporter, deps dependencies) int {
	if len(args) == 0 {
		r.text(r.stderr, usageText)
		return 2
	}
	switch args[0] {
	case "serve":
		return runProcess(ctx, contractServe, args[1:], stdin, r)
	case "agent":
		return runProcess(ctx, contractAgent, args[1:], stdin, r)
	case "health":
		return healthAction(ctx, args[1:], r)
	case "install":
		return installAction(ctx, args[1:], r, deps)
	case "uninstall":
		return uninstallAction(ctx, args[1:], r, deps)
	case "trust":
		return trustAction(ctx, args[1:], r)
	case "help", "-h", "--help":
		r.text(r.stdout, usageText)
		return 0
	default:
		r.err("sallyport: unknown command %q\n", args[0])
		r.text(r.stderr, usageText)
		return 2
	}
}

const (
	contractServe = "serve"
	contractAgent = "agent"
)

const usageText = `usage: sallyport <command> [flags]

commands:
  serve      run the integrated MCP controller (stdio or streamable-http)
  agent      run the standalone agent (stdio, streamable-http or rdpvc)
  health     report the local version, platform and state
  install    register this binary as the agent's scheduled task
  uninstall  remove the agent's scheduled task
  trust      list or approve first-seen SSH host keys

run "sallyport <command> -h" for the flags of one command
`

func runProcess(ctx context.Context, mode string, args []string, stdin io.Reader, r *reporter) int {
	launch, err := parseLaunch(mode, args, r.stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		r.err("sallyport %s: %v\n", mode, err)
		return 2
	}
	ctx, stop := signalContext(ctx)
	defer stop()
	runtime, err := NewRuntime(ctx, launch, Streams{In: stdin, Out: r.stdout, Diagnostic: r.stderr})
	if err != nil {
		r.err("sallyport %s: %v\n", mode, err)
		return 1
	}
	runErr := runtime.Run(ctx)
	closeErr := runtime.Close(ctx)
	if runErr != nil {
		r.err("sallyport %s: %v\n", mode, runErr)
	}
	if closeErr != nil {
		r.err("sallyport %s: cleanup: %v\n", mode, closeErr)
	}
	if runErr != nil || closeErr != nil {
		return 1
	}
	return 0
}

func parseLaunch(mode string, args []string, stderr io.Writer) (Launch, error) {
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	transport := flags.String("transport", "", "stdio, streamable-http or rdpvc")
	configPath := flags.String("config", "", "path to the one configuration file")
	build := flags.String("build", "", "internal 16-hex agent build identity (rdpvc only)")
	if err := flags.Parse(args); err != nil {
		return Launch{}, err
	}
	if flags.NArg() != 0 {
		return Launch{}, fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	if *transport == "" {
		return Launch{}, errors.New("an explicit -transport is required")
	}
	if *configPath == "" {
		return Launch{}, errors.New("an explicit -config path is required")
	}
	switch mode {
	case contractServe:
		switch *transport {
		case "stdio", "streamable-http":
		default:
			return Launch{}, fmt.Errorf("serve does not support transport %q", *transport)
		}
		if *build != "" {
			return Launch{}, errors.New("-build applies only to the agent rdpvc transport")
		}
	case contractAgent:
		switch *transport {
		case "stdio", "streamable-http":
			if *build != "" {
				return Launch{}, errors.New("-build applies only to the agent rdpvc transport")
			}
		case "rdpvc":
			if *build == "" {
				return Launch{}, errors.New("the rdpvc transport requires -build")
			}
			if !validBuildID(*build) {
				return Launch{}, errors.New("-build must be exactly 16 hex characters")
			}
		default:
			return Launch{}, fmt.Errorf("agent does not support transport %q", *transport)
		}
	default:
		return Launch{}, fmt.Errorf("unknown process mode %q", mode)
	}
	return Launch{
		Mode:       contract.ProcessMode(mode),
		Transport:  contract.Transport(*transport),
		ConfigPath: *configPath,
		BuildID:    *build,
	}, nil
}

// signalContext turns the first interrupt into a clean cancellation. After the
// first signal the handler is stopped, so a second interrupt has its default
// immediate effect instead of waiting out the bounded cleanup grace.
func signalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-signals:
			cancel()
		case <-ctx.Done():
		}
		signal.Stop(signals)
	}()
	return ctx, func() {
		signal.Stop(signals)
		cancel()
		<-done
	}
}
