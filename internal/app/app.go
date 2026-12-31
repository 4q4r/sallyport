// Package app is the one composition root of the unified Sallyport process.
//
// It loads the single strict TOML file, opens the generation-owned private
// roots and stores, builds the access policy, credential source, diagnostics
// sink and the SSH and RDP facades with explicit consumer return-type
// bridges, and exposes exactly one selected process mode and transport:
//
//   - serve over stdio or Streamable HTTP,
//   - agent over stdio or Streamable HTTP,
//   - agent over the Windows RDPVC desktop channel.
//
// The root owns the process lifecycle: it opens no channel, binds no listener
// and starts no worker before configuration, mode, transport and build
// identity have been validated, and Close stops admission, cancels owned work,
// joins it and removes the private roots within the configured grace.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/access"
	"github.com/4q4r/sallyport/internal/config"
	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/credential"
	"github.com/4q4r/sallyport/internal/diagnostics"
	"github.com/4q4r/sallyport/internal/input"
	"github.com/4q4r/sallyport/internal/mcpserver"
	"github.com/4q4r/sallyport/internal/output"
	"github.com/4q4r/sallyport/internal/privatefs"
	"github.com/4q4r/sallyport/internal/rdp"
	"github.com/4q4r/sallyport/internal/ssh"
)

const (
	oauthMaxTokenBytes int64 = 16 << 10
	oauthMaxJWKSBytes  int64 = 1 << 20

	defaultShutdownGrace = 10 * time.Second
)

// Launch is the validated process identity selected by the CLI. It carries no
// policy: every limit, target, grant and path comes from the one TOML file.
type Launch struct {
	Mode       contract.ProcessMode
	Transport  contract.Transport
	ConfigPath string
	BuildID    string
}

// Streams are the caller-owned stdio endpoints. They are never closed by the
// application; the transport only stops reading or writing.
type Streams struct {
	In         io.Reader
	Out        io.Writer
	Diagnostic io.Writer
}

// Runtime is one composed process generation. All components share one life
// context owned by this root and are joined by Close.
type Runtime struct {
	launch     Launch
	streams    Streams
	generation contract.Generation
	limits     contract.Limits
	options    config.ModeOptions

	backends *backends

	server   *mcpserver.Server
	verifier *mcpserver.OAuthVerifier
	handler  http.Handler
	tls      *tls.Config

	mu         sync.Mutex
	closed     bool
	started    bool
	listener   net.Listener
	httpServer *http.Server

	closeOnce sync.Once
	closeErr  error
}

// backends are the process-owned components shared by every selected mode.
type backends struct {
	life           context.Context
	cancel         context.CancelFunc
	generation     contract.Generation
	localPrincipal contract.PrincipalID
	policy         *access.Policy
	creds          *credential.Store
	logger         *diagnostics.Logger
	outRoot        *privatefs.Root
	inRoot         *privatefs.Root
	outputs        *output.Store
	inputs         *input.Store
	ssh            *ssh.Manager
	rdp            *rdp.Service
	started        bool
}

// NewRuntime validates the launch, loads the explicit configuration, and
// composes the selected process. It never binds a listener, opens an agent
// channel or starts remote I/O.
func NewRuntime(ctx context.Context, launch Launch, streams Streams) (*Runtime, error) {
	if ctx == nil {
		return nil, errors.New("app: a lifecycle context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	if err := validateStreams(streams); err != nil {
		return nil, err
	}
	if err := validateLaunchShape(launch); err != nil {
		return nil, err
	}
	snapshot, err := config.Load(launch.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("app: loading the configuration: %w", err)
	}
	options, err := snapshot.ModeOptions(launch.Mode, launch.Transport)
	if err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	if launch.Transport == contract.Transport("rdpvc") && !validBuildID(launch.BuildID) {
		return nil, fmt.Errorf("app: the rdpvc transport needs a 16-hex internal build identity")
	}
	generation, err := newGeneration()
	if err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	limits := snapshot.Limits()
	life, cancel := context.WithCancel(ctx)
	b, err := openBackends(life, cancel, snapshot, options, launch, generation, limits)
	if err != nil {
		cancel()
		return nil, err
	}
	r := &Runtime{
		launch:     launch,
		streams:    streams,
		generation: generation,
		limits:     limits,
		options:    options,
		backends:   b,
	}
	if err := r.composeMCP(snapshot, options); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), defaultShutdownGrace)
		defer cleanupCancel()
		return nil, errors.Join(err, b.close(cleanupCtx))
	}
	if err := b.start(); err != nil {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), defaultShutdownGrace)
		defer cleanupCancel()
		return nil, errors.Join(err, b.close(cleanupCtx))
	}
	return r, nil
}

func validateStreams(streams Streams) error {
	if streams.In == nil || streams.Out == nil || streams.Diagnostic == nil {
		return errors.New("app: stdio streams must be non-nil")
	}
	return nil
}

func validateLaunchShape(launch Launch) error {
	switch launch.Mode {
	case contract.ProcessMode("serve"), contract.ProcessMode("agent"):
	default:
		return fmt.Errorf("app: unknown process mode %q", launch.Mode)
	}
	if launch.ConfigPath == "" {
		return errors.New("app: an explicit configuration path is required")
	}
	if launch.BuildID != "" && !validBuildID(launch.BuildID) {
		return errors.New("app: the internal build identity must be 16 hex characters")
	}
	switch launch.Transport {
	case contract.Transport("stdio"), contract.Transport("streamable-http"):
		if launch.BuildID != "" {
			return errors.New("app: the build identity applies only to the agent rdpvc transport")
		}
	case contract.Transport("rdpvc"):
		if launch.Mode != contract.ProcessMode("agent") {
			return errors.New("app: the rdpvc transport requires agent mode")
		}
		if launch.BuildID == "" {
			return errors.New("app: the rdpvc transport needs a 16-hex internal build identity")
		}
	default:
		return fmt.Errorf("app: unknown transport %q", launch.Transport)
	}
	return nil
}

// openBackends constructs the shared components in dependency order. An error
// unwinds everything already opened.
func openBackends(
	life context.Context,
	cancel context.CancelFunc,
	snapshot *config.Snapshot,
	options config.ModeOptions,
	launch Launch,
	generation contract.Generation,
	limits contract.Limits,
) (_ *backends, err error) {
	b := &backends{life: life, cancel: cancel}
	var opened []func(context.Context) error
	defer func() {
		if err == nil {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), defaultShutdownGrace)
		defer cleanupCancel()
		err = errors.Join(err, unwind(cleanupCtx, opened))
	}()

	logger, loggerErr := diagnostics.NewLogger(diagnostics.Options{
		Level:        options.Logging.Level,
		Destination:  options.Logging.Destination,
		FilePath:     options.Logging.FilePath,
		MaxFileBytes: options.Logging.MaxFileBytes,
		MaxFiles:     options.Logging.MaxFiles,
	})
	if loggerErr != nil {
		return nil, fmt.Errorf("app: opening the diagnostics sink: %w", loggerErr)
	}
	b.logger = logger
	opened = append(opened, func(context.Context) error { return logger.Close() })

	policyConfig := snapshot.Policy()
	policy, policyErr := access.NewPolicy(policyConfig)
	if policyErr != nil {
		return nil, fmt.Errorf("app: building the access policy: %w", policyErr)
	}
	b.policy = policy

	creds, credsErr := credential.NewStore(credential.Options{MaxSourceBytes: credential.MaxSourceBytes})
	if credsErr != nil {
		return nil, fmt.Errorf("app: opening the credential source: %w", credsErr)
	}
	b.creds = creds
	opened = append(opened, func(context.Context) error { return creds.Close() })

	outDirectory := options.OutputDirectory
	if outDirectory == "" {
		outDirectory, err = defaultRootDirectory("output", generation)
		if err != nil {
			return nil, fmt.Errorf("app: choosing the output root: %w", err)
		}
	}
	outRoot, outRootErr := privatefs.OpenRoot(privatefs.Options{
		Directory:  outDirectory,
		Generation: generation,
		Purpose:    "output",
	})
	if outRootErr != nil {
		return nil, fmt.Errorf("app: opening the output root: %w", outRootErr)
	}
	b.outRoot = outRoot
	opened = append(opened, outRoot.Cleanup)

	inDirectory := options.InputDirectory
	if inDirectory == "" {
		inDirectory, err = defaultRootDirectory("input", generation)
		if err != nil {
			return nil, fmt.Errorf("app: choosing the input root: %w", err)
		}
	}
	inRoot, inRootErr := privatefs.OpenRoot(privatefs.Options{
		Directory:  inDirectory,
		Generation: generation,
		Purpose:    "input",
	})
	if inRootErr != nil {
		return nil, fmt.Errorf("app: opening the input root: %w", inRootErr)
	}
	b.inRoot = inRoot
	opened = append(opened, inRoot.Cleanup)

	outputs, outputsErr := output.NewStore(
		output.Options{Limits: limits.Output, Generation: generation},
		output.Dependencies{
			OpenFile:   outRoot.Open,
			RemoveFile: outRoot.Remove,
			Authorizer: policy,
			Clock:      systemClock{},
			NewID:      newOpaqueID,
		},
	)
	if outputsErr != nil {
		return nil, fmt.Errorf("app: opening the output spool: %w", outputsErr)
	}
	b.outputs = outputs
	opened = append(opened, outputs.Close)

	inputs, inputsErr := input.NewStore(
		input.Options{Limits: limits.Input, Generation: generation},
		input.Dependencies{
			OpenFile:      inRoot.Open,
			RemoveFile:    inRoot.Remove,
			PrepareAtomic: atomicPreparer(inRoot),
			Authorizer:    policy,
			Clock:         systemClock{},
			NewID:         newOpaqueID,
		},
	)
	if inputsErr != nil {
		return nil, fmt.Errorf("app: opening the input store: %w", inputsErr)
	}
	b.inputs = inputs
	opened = append(opened, inputs.Close)

	resolver := productionResolver()
	dialer := productionDialer()
	clock := systemClock{}

	// Trust seeding covers configured profiles and the raw-endpoint pair, so a
	// short-lived trust command sees pending keys for raw-only configurations
	// without any named target. The synthetic carrier never enters the policy.
	trustTargets := append([]contract.Target(nil), policyConfig.Targets...)
	if policyConfig.AllowRawSSH && policyConfig.SSHKnownHostsFile != "" && policyConfig.SSHPendingTrustFile != "" {
		trustTargets = append(trustTargets, contract.Target{Trust: contract.TrustPolicy{
			KnownHostsFile:   policyConfig.SSHKnownHostsFile,
			PendingTrustFile: policyConfig.SSHPendingTrustFile,
		}})
	}
	sshManager, sshErr := ssh.NewManager(life,
		ssh.Options{Limits: limits, Generation: generation},
		ssh.Dependencies{
			Authorizer:   policy,
			Credentials:  sshCredentials{store: creds},
			Outputs:      sshOutputs{store: outputs},
			Inputs:       sshInputs{store: inputs},
			Resolver:     resolver,
			Dialer:       dialer,
			Clock:        clock,
			NewID:        newOpaqueID,
			Jitter:       jitter,
			TrustTargets: trustTargets,
		},
	)
	if sshErr != nil {
		return nil, fmt.Errorf("app: building the SSH facade: %w", sshErr)
	}
	b.ssh = sshManager
	opened = append(opened, sshManager.Close)

	rdpService, rdpErr := rdp.NewService(life,
		rdp.Options{Mode: launch.Mode, Generation: generation, Limits: limits},
		rdp.Dependencies{
			Authorizer:  policy,
			Credentials: rdpCredentials{store: creds},
			Outputs:     rdpOutputs{store: outputs},
			Uploads:     inputs,
			Resolver:    resolver,
			Dialer:      dialer,
			Clock:       clock,
			NewID:       newOpaqueID,
			Jitter:      jitter,
		},
	)
	if rdpErr != nil {
		return nil, fmt.Errorf("app: building the RDP facade: %w", rdpErr)
	}
	b.rdp = rdpService
	opened = append(opened, rdpService.Close)

	b.localPrincipal = policyConfig.LocalPrincipal
	b.generation = generation
	return b, nil
}

func unwind(ctx context.Context, closers []func(context.Context) error) error {
	var errs []error
	for i := len(closers) - 1; i >= 0; i-- {
		if err := closers[i](ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// composeMCP builds the adapter and its HTTP boundary for every transport that
// carries MCP messages. The RDPVC-only agent launch has no MCP endpoint and no
// incoming HTTP policy projection.
func (r *Runtime) composeMCP(snapshot *config.Snapshot, options config.ModeOptions) error {
	if r.launch.Transport == contract.Transport("rdpvc") {
		return nil
	}
	deps := mcpserver.Dependencies{
		SSH:            r.backends.ssh,
		RDP:            r.backends.rdp,
		Results:        r.backends.outputs,
		CommandUploads: r.backends.ssh,
		Targets:        r.backends.policy,
	}
	if options.HTTP.OAuth.Enabled {
		verifier, err := mcpserver.NewOAuthVerifier(mcpserver.VerifierOptions{
			Issuer:         options.HTTP.OAuth.Issuer,
			Audience:       options.HTTP.OAuth.Audience,
			JWKSURL:        options.HTTP.OAuth.JWKSURL,
			RequiredScopes: append([]string(nil), options.HTTP.OAuth.RequiredScopes...),
			Mappings:       principalMappings(options.HTTP.OAuth.PrincipalMappings),
			MaxTokenBytes:  oauthMaxTokenBytes,
			MaxJWKSBytes:   oauthMaxJWKSBytes,
		}, nil, systemClock{})
		if err != nil {
			return fmt.Errorf("app: building the OAuth verifier: %w", err)
		}
		r.verifier = verifier
		deps.Tokens = verifier
	}
	server, err := mcpserver.NewServer(mcpserver.Options{
		Generation:     r.generation,
		LocalPrincipal: r.backends.localPrincipal,
		Limits:         r.limits,
		Mode:           r.launch.Mode,
	}, deps)
	if err != nil {
		return fmt.Errorf("app: building the MCP adapter: %w", err)
	}
	r.server = server
	if r.launch.Transport != contract.Transport("streamable-http") {
		return nil
	}
	tlsConfig, err := loadTLS(options.HTTP.CertificateFile, options.HTTP.KeyFile)
	if err != nil {
		return fmt.Errorf("app: loading the TLS identity: %w", err)
	}
	r.tls = tlsConfig
	handler, err := server.HTTPHandler(mcpserver.HTTPOptions{
		Address:             options.HTTP.Address,
		NetworkEnabled:      options.HTTP.NetworkEnabled,
		AllowedHosts:        append([]string(nil), options.HTTP.AllowedHosts...),
		AllowedOrigins:      append([]string(nil), options.HTTP.AllowedOrigins...),
		ClientIPPrefixes:    append([]netip.Prefix(nil), options.HTTP.ClientIPPrefixes...),
		OAuthEnabled:        options.HTTP.OAuth.Enabled,
		OAuthIssuer:         options.HTTP.OAuth.Issuer,
		OAuthAudience:       options.HTTP.OAuth.Audience,
		MetadataPath:        options.HTTP.OAuth.MetadataPath,
		OAuthScopes:         append([]string(nil), options.HTTP.OAuth.RequiredScopes...),
		TLSConfigured:       tlsConfig != nil,
		MaxRequestBodyBytes: options.HTTP.MaxRequestBodyBytes,
	})
	if err != nil {
		return fmt.Errorf("app: building the HTTP boundary: %w", err)
	}
	r.handler = handler
	return nil
}

func principalMappings(mappings []config.PrincipalMapping) []mcpserver.PrincipalMapping {
	out := make([]mcpserver.PrincipalMapping, 0, len(mappings))
	for _, mapping := range mappings {
		out = append(out, mcpserver.PrincipalMapping{
			Issuer:    mapping.Issuer,
			Subject:   mapping.Subject,
			Principal: mapping.Principal,
		})
	}
	return out
}

func loadTLS(certificateFile, keyFile string) (*tls.Config, error) {
	if certificateFile == "" && keyFile == "" {
		return nil, nil
	}
	if certificateFile == "" || keyFile == "" {
		return nil, errors.New("certificate and key must be configured together")
	}
	pair, err := tls.LoadX509KeyPair(certificateFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// Run serves the one selected transport until the caller cancels or the
// transport ends. A cancellation is a clean stop, not an error.
func (r *Runtime) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("app: a run context is required")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("app: the runtime is closed")
	}
	if r.started {
		r.mu.Unlock()
		return errors.New("app: the runtime is already running")
	}
	r.started = true
	r.mu.Unlock()

	switch r.launch.Transport {
	case contract.Transport("stdio"):
		if r.server == nil {
			return errors.New("app: no MCP adapter for the stdio transport")
		}
		err := r.server.ServeStdio(ctx, r.streams.In, r.streams.Out, r.streams.Diagnostic, r.options.StdioMaxRequestBytes)
		if ctx.Err() != nil {
			return nil
		}
		return err
	case contract.Transport("streamable-http"):
		return r.serveHTTP(ctx)
	case contract.Transport("rdpvc"):
		return r.backends.rdp.RunAgentChannel(ctx, r.launch.BuildID)
	default:
		return fmt.Errorf("app: unknown transport %q", r.launch.Transport)
	}
}

func (r *Runtime) serveHTTP(ctx context.Context) error {
	if r.server == nil || r.handler == nil {
		return errors.New("app: no MCP HTTP boundary for this launch")
	}
	listener, err := net.Listen("tcp", r.options.HTTP.Address)
	if err != nil {
		return fmt.Errorf("app: listening: %w", err)
	}
	if r.tls != nil {
		listener = tls.NewListener(listener, r.tls)
	}
	server := &http.Server{
		Handler:           r.handler,
		ReadHeaderTimeout: r.limits.Timeouts.RequestRead,
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return listener.Close()
	}
	r.listener = listener
	r.httpServer = server
	r.mu.Unlock()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("app: serving HTTP: %w", err)
	}

	grace := r.shutdownGrace()
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	shutdownErr := server.Shutdown(shutdownCtx)
	var closeErr error
	if shutdownErr != nil {
		closeErr = server.Close()
	}
	result := <-serveErr
	if errors.Is(result, http.ErrServerClosed) {
		result = nil
	}
	if shutdownErr != nil {
		return errors.Join(fmt.Errorf("app: shutting down HTTP: %w", shutdownErr), closeErr, result)
	}
	return result
}

func (r *Runtime) shutdownGrace() time.Duration {
	if r.limits.Timeouts.ShutdownGrace > 0 {
		return r.limits.Timeouts.ShutdownGrace
	}
	return defaultShutdownGrace
}

// Close stops admission, cancels and joins every owned component, and removes
// the private roots. Cleanup keeps its own grace even when the process context
// was already cancelled by a signal; repeated calls return the first result.
func (r *Runtime) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		r.closeErr = r.close(ctx)
	})
	return r.closeErr
}

func (r *Runtime) close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.shutdownGrace())
	defer cancel()

	r.mu.Lock()
	r.closed = true
	server := r.httpServer
	r.mu.Unlock()

	var errs []error
	if server != nil {
		if err := server.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, fmt.Errorf("app: shutting down HTTP: %w", errors.Join(err, server.Close())))
		}
	}
	if r.backends != nil {
		if err := r.backends.close(shutdownCtx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// start records the one lifecycle event after every component was composed.
func (b *backends) start() error {
	if b == nil || b.logger == nil {
		return nil
	}
	b.started = true
	// Lifecycle events are process facts, not request work: a caller cancel
	// must not suppress them, while a broken sink still fails the start.
	if err := b.logger.Record(context.WithoutCancel(b.life), diagnostics.Event{Code: "info.server_started", Reference: string(b.generation)}); err != nil {
		return fmt.Errorf("app: recording the start event: %w", err)
	}
	return nil
}

// close stops admission in the facades, cancels the shared life, joins the
// owned workers and only then lets the stores and roots clean their files.
func (b *backends) close(ctx context.Context) error {
	if b == nil {
		return nil
	}
	var errs []error
	if b.ssh != nil {
		if err := b.ssh.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: closing SSH work: %w", err))
		}
	}
	if b.rdp != nil {
		if err := b.rdp.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: closing RDP work: %w", err))
		}
	}
	if b.cancel != nil {
		b.cancel()
	}
	if b.outputs != nil {
		if err := b.outputs.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: closing the output spool: %w", err))
		}
	}
	if b.inputs != nil {
		if err := b.inputs.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: closing the input store: %w", err))
		}
	}
	if b.outRoot != nil {
		if err := b.outRoot.Cleanup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: cleaning the output root: %w", err))
		}
	}
	if b.inRoot != nil {
		if err := b.inRoot.Cleanup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("app: cleaning the input root: %w", err))
		}
	}
	if b.creds != nil {
		if err := b.creds.Close(); err != nil {
			errs = append(errs, fmt.Errorf("app: closing the credential source: %w", err))
		}
	}
	if b.logger != nil {
		if b.started {
			if err := b.logger.Record(ctx, diagnostics.Event{Code: "info.server_stopped", Reference: string(b.generation)}); err != nil {
				errs = append(errs, fmt.Errorf("app: recording the stop event: %w", err))
			}
		}
		if err := b.logger.Close(); err != nil {
			errs = append(errs, fmt.Errorf("app: closing the diagnostics sink: %w", err))
		}
	}
	return errors.Join(errs...)
}
