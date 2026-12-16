// Package config loads the single strict TOML file that configures every
// Sallyport process mode. It performs no network, credential-file or backend
// I/O; values are validated and normalized into immutable application options.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	localPrincipal contract.PrincipalID = "local"

	protocolSSH contract.Protocol   = "ssh"
	protocolRDP contract.Protocol   = "rdp"
	modeRemote  contract.TargetMode = "remote"
	modeLocal   contract.TargetMode = "local"

	processServe contract.ProcessMode = "serve"
	processAgent contract.ProcessMode = "agent"

	transportStdio contract.Transport = "stdio"
	transportHTTP  contract.Transport = "streamable-http"
	transportRDPVC contract.Transport = "rdpvc"

	defaultOAuthMetadataPath = "/.well-known/oauth-protected-resource"

	maxConfigArgumentBytes = 4 << 20
	maxRDPFrameBytes       = 64 << 20
	envelopeReserveBytes   = 4096
	// emittedPayloadCopies is how many times one outbound payload appears in a
	// success response. The adapter emits the typed projection as structured
	// content and duplicates the same projection as JSON text (a deliberate
	// client-compatibility shape), and both copies base64-encode page data and
	// non-image inline data.
	emittedPayloadCopies = 2
	// inlineEmittedCopies is the worst-case expansion of the encoded inline
	// result allowance in a success response. The agent encodes its wire
	// payload with encoding/json/v2, which leaves '<', '>', '&' as raw
	// one-byte characters and U+2028/U+2029 as raw three-byte UTF-8. The
	// success response serializes the structured copy and the duplicated JSON
	// text through Go's HTML-escaping v1 encoder (successResult's json.Marshal
	// and the SDK's CallToolResult.MarshalJSON), so each of those characters
	// costs six bytes (\u003c) in the structured copy and seven bytes
	// (\\u003c, the escaped backslash) in the duplicated text: thirteen bytes
	// per wire byte. An image block emits its MIME a third time: inlineImages
	// passes the same string to mcp.ImageContent.MIMEType, whose MarshalJSON
	// escapes it again, for six more bytes per character and nineteen bytes
	// per wire byte. Quotes and backslashes cost at most four times in an
	// image MIME (two wire bytes become two structured, four duplicated and
	// two MIME bytes) and three times in text fields, U+2028/U+2029 cost 6.33x
	// in an image MIME (three wire bytes become six, seven and six) and 4.33x
	// in text fields, and base64 data costs twice; nineteen is the worst legal
	// class. Image data does not raise it: the bytes are emitted once as
	// ImageContent base64 and stripped from the structured and text copies.
	inlineEmittedCopies = 19
	maxTargetNameBytes  = 128
)

// Snapshot is one validated configuration generation. It never exposes a
// mutable map or shared slice; Policy and ModeOptions return deep copies.
type Snapshot struct {
	sourcePath           string
	policy               contract.AccessPolicy
	limits               contract.Limits
	http                 HTTPOptions
	stdioMaxRequestBytes int64
	outputDirectory      string
	inputDirectory       string
	logging              LoggingOptions
	rdpTools             RDPToolPolicy
}

// ModeOptions describes only the selected launch configuration. It never
// contains credential values or credential-file contents.
type ModeOptions struct {
	HTTP                 HTTPOptions
	StdioMaxRequestBytes int64
	OutputDirectory      string
	InputDirectory       string
	Logging              LoggingOptions
}

// HTTPOptions is the selected incoming HTTP policy. ClientIPPrefixes is always
// an independent normalized copy; callers cannot mutate a running snapshot.
type HTTPOptions struct {
	Address             string
	NetworkEnabled      bool
	AllowedHosts        []string
	AllowedOrigins      []string
	ClientIPPrefixes    []netip.Prefix
	MaxRequestBodyBytes int64
	CertificateFile     string
	KeyFile             string
	OAuth               OAuthOptions
}

// OAuthOptions configures verified resource-server token validation. It is
// distinct from the removed legacy standalone-agent OAuth client settings.
type OAuthOptions struct {
	Enabled           bool
	Issuer            string
	Audience          string
	RequiredScopes    []string
	MetadataPath      string
	JWKSURL           string
	PrincipalMappings []PrincipalMapping
}

// PrincipalMapping maps one verified issuer/subject pair to a local principal.
type PrincipalMapping struct {
	Issuer    string
	Subject   string
	Principal contract.PrincipalID
}

// LoggingOptions is the validated diagnostic logging policy.
type LoggingOptions struct {
	Level        string
	Destination  string
	FilePath     string
	MaxFileBytes int64
	MaxFiles     uint32
}

// RDPToolPolicy is the global RDP tier/tool selection derived from rdp.tools.
type RDPToolPolicy struct {
	Tier2Enabled bool
	Tier3Enabled bool
	Enabled      []contract.ToolName
	Disabled     []contract.ToolName
}

// Load reads exactly the given file. There is no working-directory, HOME or
// alternate-file search, no flag/environment precedence and no fallback chain.
func Load(path string) (*Snapshot, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("configuration path is required; the unified TOML file is selected explicitly")
	}
	expanded, err := expandUser(path)
	if err != nil {
		return nil, fmt.Errorf("configuration path %q: %w", path, err)
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return nil, fmt.Errorf("configuration path %q: %w", path, err)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", abs, err)
	}

	raw := defaultRaw()
	meta, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", abs, err)
	}
	// A value-preserving view of the same document lets migration guidance
	// quote the disposition of the three legacy boolean settings without ever
	// treating a legacy value as runtime policy.
	var document map[string]any
	if _, docErr := toml.Decode(string(data), &document); docErr != nil {
		document = nil
	}
	if err := rejectLegacy(meta, document); err != nil {
		return nil, fmt.Errorf("config %s: %w", abs, err)
	}
	if err := rejectUnknown(meta); err != nil {
		return nil, fmt.Errorf("config %s: %w", abs, err)
	}
	snap, err := buildSnapshot(abs, &raw)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", abs, err)
	}
	return snap, nil
}

// SourcePath is the absolute path of the one file this snapshot came from.
func (s *Snapshot) SourcePath() string { return s.sourcePath }

// Limits returns the finite global limits selected by this snapshot.
func (s *Snapshot) Limits() contract.Limits { return s.limits }

// Policy returns an independent copy of the immutable authorization policy.
func (s *Snapshot) Policy() contract.AccessPolicy { return cloneAccessPolicy(s.policy) }

// RDPTools returns an independent copy of the global RDP tool selection.
func (s *Snapshot) RDPTools() RDPToolPolicy {
	out := s.rdpTools
	out.Enabled = append([]contract.ToolName(nil), s.rdpTools.Enabled...)
	out.Disabled = append([]contract.ToolName(nil), s.rdpTools.Disabled...)
	return out
}

// ModeOptions validates the requested launch mode/transport and returns the
// selected options. HTTP options are present only for streamable HTTP.
func (s *Snapshot) ModeOptions(mode contract.ProcessMode, transport contract.Transport) (ModeOptions, error) {
	switch mode {
	case processServe, processAgent:
	default:
		return ModeOptions{}, fmt.Errorf("unknown process mode %q", mode)
	}
	switch transport {
	case transportStdio:
	case transportHTTP:
	case transportRDPVC:
		if mode != processAgent {
			return ModeOptions{}, fmt.Errorf("transport %q requires agent mode", transport)
		}
	default:
		return ModeOptions{}, fmt.Errorf("unknown transport %q", transport)
	}
	if mode == processServe {
		for _, target := range s.policy.Targets {
			if target.Mode == modeLocal {
				return ModeOptions{}, fmt.Errorf("controller mode rejects local target profile %q", target.ID)
			}
		}
	}
	opts := ModeOptions{
		StdioMaxRequestBytes: s.stdioMaxRequestBytes,
		OutputDirectory:      s.outputDirectory,
		InputDirectory:       s.inputDirectory,
		Logging:              s.logging,
	}
	if transport == transportHTTP {
		if len(s.http.AllowedHosts) == 0 {
			return ModeOptions{}, errors.New("streamable HTTP requires at least one allowed_hosts entry")
		}
		if len(s.http.AllowedOrigins) == 0 {
			return ModeOptions{}, errors.New("streamable HTTP requires at least one allowed_origins entry")
		}
		opts.HTTP = s.http.clone()
	}
	return opts, nil
}

func (h HTTPOptions) clone() HTTPOptions {
	out := h
	out.AllowedHosts = append([]string(nil), h.AllowedHosts...)
	out.AllowedOrigins = append([]string(nil), h.AllowedOrigins...)
	out.ClientIPPrefixes = append([]netip.Prefix(nil), h.ClientIPPrefixes...)
	out.OAuth.RequiredScopes = append([]string(nil), h.OAuth.RequiredScopes...)
	out.OAuth.PrincipalMappings = append([]PrincipalMapping(nil), h.OAuth.PrincipalMappings...)
	return out
}

func buildSnapshot(abs string, raw *rawConfig) (*Snapshot, error) {
	dir := filepath.Dir(abs)
	httpOpts, err := buildHTTP(&raw.Server.HTTP, dir)
	if err != nil {
		return nil, err
	}
	limits, err := buildLimits(raw)
	if err != nil {
		return nil, err
	}
	logging, err := buildLogging(&raw.Logging, dir)
	if err != nil {
		return nil, err
	}
	outputDir, err := resolveOperatorPath(dir, raw.Output.SpoolDirectory)
	if err != nil {
		return nil, fmt.Errorf("output.spool_directory: %w", err)
	}
	inputDir, err := resolveOperatorPath(dir, raw.Input.StagingDirectory)
	if err != nil {
		return nil, fmt.Errorf("input.staging_directory: %w", err)
	}
	policy, rdpTools, err := buildPolicy(raw, dir, limits)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{
		sourcePath:           abs,
		policy:               policy,
		limits:               limits,
		http:                 httpOpts,
		stdioMaxRequestBytes: raw.Server.Stdio.MaxRequestBytes,
		outputDirectory:      outputDir,
		inputDirectory:       inputDir,
		logging:              logging,
		rdpTools:             rdpTools,
	}
	return snap, nil
}

// --- path and conversion helpers -----------------------------------------

func expandUser(path string) (string, error) {
	if path == "~" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		return home, nil
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

func resolveOperatorPath(dir, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if hasControl(raw) {
		return "", errors.New("path contains a control character")
	}
	expanded, err := expandUser(raw)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(expanded) {
		return filepath.Clean(expanded), nil
	}
	return filepath.Join(dir, expanded), nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validIdentifier(s string) bool {
	if len(s) == 0 || len(s) > maxTargetNameBytes {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func cloneAccessPolicy(p contract.AccessPolicy) contract.AccessPolicy {
	out := p
	out.AllowedSSHHosts = append([]string(nil), p.AllowedSSHHosts...)
	out.AllowedSSHResolvedIPs = append([]netip.Addr(nil), p.AllowedSSHResolvedIPs...)
	out.Targets = make([]contract.Target, len(p.Targets))
	for i, target := range p.Targets {
		out.Targets[i] = cloneTarget(target)
	}
	out.Credentials = append([]contract.CredentialSource(nil), p.Credentials...)
	out.Grants = make([]contract.Grant, len(p.Grants))
	for i, grant := range p.Grants {
		out.Grants[i] = cloneGrant(grant)
	}
	return out
}

func cloneTarget(t contract.Target) contract.Target {
	out := t
	out.AllowedResolvedIPs = append([]netip.Addr(nil), t.AllowedResolvedIPs...)
	out.AllowedPaths = append([]string(nil), t.AllowedPaths...)
	out.Tools = append([]contract.ToolName(nil), t.Tools...)
	return out
}

func cloneGrant(g contract.Grant) contract.Grant {
	out := g
	out.Targets = append([]contract.TargetID(nil), g.Targets...)
	out.Tools = append([]contract.ToolName(nil), g.Tools...)
	out.Credentials = append([]contract.CredentialRef(nil), g.Credentials...)
	return out
}
