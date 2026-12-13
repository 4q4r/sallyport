package mcpserver

import (
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// protocolVersion is the MCP revision this adapter is built for. W10 uses the
// same value for transport header negotiation.
const protocolVersion = "2026-07-28"

// Server is the immutable registry plus the protocol boundary. It owns no
// goroutines, transports or backend lifetime; those belong to the root and to
// W10.
type Server struct {
	opts     Options
	owner    contract.Owner
	limits   contract.Limits
	deps     Dependencies
	registry map[contract.ToolName]descriptor
	schemas  map[string]any
	// cataloguePayload is the exact result payload of tools/list for this
	// server, measured once at construction so admission reserves the real
	// catalogue rather than an empty success object.
	cataloguePayload []byte
	// synthetic memoizes the measured payloads of the reserve pages this
	// adapter constructs for itself. Both pages are pure functions of their
	// key, so a hit is exact; clones share the cache because the key alone
	// determines the payload and every clone annotates with the same identity.
	//
	// It is a pointer on purpose: the cache embeds the mutex that guards its
	// maps, and transport.go's principal clone copies the Server value
	// (clone := *s). A value field would make that copy duplicate a lock,
	// which go vet's copylocks check rejects. Sharing the pointee is also the
	// intended semantics — one cache per server, across principal clones.
	synthetic *syntheticPageCache
	impl      *mcp.Implementation
	mcp       *mcp.Server
}

// Options are the adapter's process identity and limits. ProtocolVersion must
// be the pinned revision; an empty value defaults to it.
type Options struct {
	Generation      contract.Generation
	LocalPrincipal  contract.PrincipalID
	Limits          contract.Limits
	ProtocolVersion string
	Mode            contract.ProcessMode
}

// Dependencies are the consumer-owned backend ports. Tokens is optional for
// the explicitly permitted trusted-local/stdio mode; W10 requires a real
// verifier before it enables OAuth.
type Dependencies struct {
	SSH            SSH
	RDP            RDP
	Results        Results
	CommandUploads CommandUploads
	Targets        Targets
	Tokens         TokenVerifier
}

// NewServer validates the identity, limits and ports, then builds the frozen
// 75-tool registry. Registration never imports or inspects a backend package.
func NewServer(opts Options, deps Dependencies) (*Server, error) {
	if err := validateOptions(&opts); err != nil {
		return nil, err
	}
	if err := validateDependencies(deps); err != nil {
		return nil, err
	}
	schemas, err := loadOutputSchemas()
	if err != nil {
		return nil, err
	}
	registry, err := buildRegistry(opts.Limits, schemas)
	if err != nil {
		return nil, err
	}
	impl := &mcp.Implementation{Name: "sallyport", Version: string(opts.Generation)}
	s := &Server{
		opts:      opts,
		owner:     contract.Owner{Principal: opts.LocalPrincipal, ServerGeneration: opts.Generation},
		limits:    opts.Limits,
		deps:      deps,
		registry:  registry,
		schemas:   schemas,
		synthetic: &syntheticPageCache{},
		impl:      impl,
	}
	s.mcp = mcp.NewServer(impl, &mcp.ServerOptions{})
	tools := make([]*mcp.Tool, 0, len(registry))
	for name, entry := range registry {
		input, err := toolargs.Schema(name, opts.Limits)
		if err != nil {
			return nil, err
		}
		output := schemas[entry.output]
		annotations := entry.annotations
		tool := &mcp.Tool{
			Name:         string(name),
			Title:        entry.title,
			Description:  entry.description,
			InputSchema:  input,
			OutputSchema: output,
			Annotations:  &annotations,
		}
		s.mcp.AddTool(tool, s.handle)
		tools = append(tools, tool)
	}
	catalogue := &mcp.ListToolsResult{Tools: tools, Cacheable: mcp.Cacheable{CacheScope: "public"}}
	catalogue.SetMeta(map[string]any{mcp.MetaKeyServerInfo: impl})
	payload, err := marshalWire(catalogue)
	if err != nil {
		return nil, err
	}
	s.cataloguePayload = payload
	return s, nil
}

func validateOptions(opts *Options) error {
	if opts.Generation == "" {
		return errors.New("mcpserver: generation is required")
	}
	if opts.LocalPrincipal == "" {
		return errors.New("mcpserver: local principal is required")
	}
	switch opts.Mode {
	case contract.ProcessMode("serve"), contract.ProcessMode("agent"):
	default:
		return fmt.Errorf("mcpserver: unsupported process mode %q", opts.Mode)
	}
	if opts.ProtocolVersion == "" {
		opts.ProtocolVersion = protocolVersion
	}
	if opts.ProtocolVersion != protocolVersion {
		return fmt.Errorf("mcpserver: unsupported protocol version %q", opts.ProtocolVersion)
	}
	limits := opts.Limits
	positive := []struct {
		name  string
		value int64
	}{
		{"output.max_response_bytes", limits.Output.MaxResponseBytes},
		{"output.page_bytes_default", limits.Output.PageBytesDefault},
		{"output.page_bytes_max", limits.Output.PageBytesMax},
		{"input.chunk_bytes", limits.Input.ChunkBytes},
		{"max_argument_bytes", limits.MaxArgumentBytes},
		{"list_items_max", int64(limits.ListItemsMax)},
	}
	for _, item := range positive {
		if item.value <= 0 {
			return fmt.Errorf("mcpserver: limits.%s must be positive", item.name)
		}
	}
	if limits.Output.MaxResponseBytes < minimumResponseBudgetBytes {
		return fmt.Errorf("mcpserver: limits.output.max_response_bytes must be at least the %d-byte exact-identifier rejection envelope", minimumResponseBudgetBytes)
	}
	if limits.Output.PageBytesDefault > limits.Output.PageBytesMax {
		return errors.New("mcpserver: limits.output.page_bytes_default must not exceed page_bytes_max")
	}
	return nil
}

func validateDependencies(deps Dependencies) error {
	if deps.SSH == nil {
		return errors.New("mcpserver: SSH dependency is required")
	}
	if deps.RDP == nil {
		return errors.New("mcpserver: RDP dependency is required")
	}
	if deps.Results == nil {
		return errors.New("mcpserver: Results dependency is required")
	}
	if deps.CommandUploads == nil {
		return errors.New("mcpserver: CommandUploads dependency is required")
	}
	if deps.Targets == nil {
		return errors.New("mcpserver: Targets dependency is required")
	}
	return nil
}
