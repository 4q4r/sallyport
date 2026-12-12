package mcpserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/4q4r/sallyport/internal/contract"
)

// defaultOAuthMetadataPath matches the configuration default for the RFC 9728
// protected resource metadata document.
const defaultOAuthMetadataPath = "/.well-known/oauth-protected-resource"

// HTTPOptions are the transport and incoming-client policy for the Streamable
// HTTP endpoint. Address and every allowlist are trusted operator
// configuration; nothing here is derived from a request.
type HTTPOptions struct {
	Address             string
	NetworkEnabled      bool
	AllowedHosts        []string
	AllowedOrigins      []string
	ClientIPPrefixes    []netip.Prefix
	OAuthEnabled        bool
	OAuthIssuer         string
	OAuthAudience       string
	MetadataPath        string
	OAuthScopes         []string
	TLSConfigured       bool
	MaxRequestBodyBytes int64
	JSONResponses       bool
}

// HTTPHandler builds the one Streamable HTTP endpoint and its health and
// protected-resource-metadata routes. Configuration that would weaken the
// network or OAuth boundary fails construction.
func (s *Server) HTTPHandler(opts HTTPOptions) (http.Handler, error) {
	if err := s.errNilServer(); err != nil {
		return nil, err
	}
	if opts.MaxRequestBodyBytes <= 0 {
		return nil, errors.New("mcpserver: http max_request_body_bytes must be positive")
	}
	if opts.MaxRequestBodyBytes == math.MaxInt64 {
		return nil, errors.New("mcpserver: http max_request_body_bytes is too large")
	}
	host, port, ok := canonicalHostPort(opts.Address)
	if !ok || port == "" {
		return nil, errors.New("mcpserver: http address must be a canonical host:port")
	}
	loopback := isLoopbackCanonicalHost(host)
	if !loopback && !opts.NetworkEnabled {
		return nil, fmt.Errorf("mcpserver: http address %q is not loopback; network_enabled is required", host)
	}
	if opts.NetworkEnabled {
		if !opts.TLSConfigured {
			return nil, errors.New("mcpserver: network http requires an actual TLS listener")
		}
		if !opts.OAuthEnabled {
			return nil, errors.New("mcpserver: network http requires verified OAuth")
		}
	}
	if opts.NetworkEnabled && s.deps.Tokens == nil {
		return nil, errors.New("mcpserver: oauth is enabled without a real token verifier")
	}
	if !opts.NetworkEnabled && !loopback {
		return nil, errors.New("mcpserver: non-loopback http requires network_enabled with TLS and OAuth")
	}

	hostsAnyPort, hostsWithPort, err := buildHostPolicy(opts.AllowedHosts)
	if err != nil {
		return nil, err
	}
	if len(hostsAnyPort) == 0 && len(hostsWithPort) == 0 {
		return nil, errors.New("mcpserver: http allowed_hosts must not be empty")
	}
	origins, err := buildOriginPolicy(opts.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	if len(origins) == 0 {
		return nil, errors.New("mcpserver: http allowed_origins must not be empty")
	}
	prefixes, err := copyClientIPPrefixes(opts.ClientIPPrefixes)
	if err != nil {
		return nil, err
	}
	handler := &httpHandler{
		server:        s,
		hostsAnyPort:  hostsAnyPort,
		hostsWithPort: hostsWithPort,
		origins:       origins,
		prefixes:      prefixes,
		maxBody:       opts.MaxRequestBodyBytes,
		oauthEnabled:  opts.OAuthEnabled,
		tls:           opts.TLSConfigured,
		clones:        make(map[contract.PrincipalID]*Server),
	}
	if opts.OAuthEnabled {
		issuer, err := secureIssuer("oauth issuer", opts.OAuthIssuer)
		if err != nil {
			return nil, err
		}
		if s.deps.Tokens == nil {
			return nil, errors.New("mcpserver: oauth is enabled without a real token verifier")
		}
		if opts.OAuthAudience == "" || opts.OAuthAudience != strings.TrimSpace(opts.OAuthAudience) || hasControlRunes(opts.OAuthAudience) {
			return nil, errors.New("mcpserver: oauth audience must be nonempty without surrounding whitespace or control characters")
		}
		metadataPath := opts.MetadataPath
		if metadataPath == "" {
			metadataPath = defaultOAuthMetadataPath
		}
		metadataPath, err = validateMetadataPath(metadataPath)
		if err != nil {
			return nil, err
		}
		scopes, err := validateScopes(opts.OAuthScopes)
		if err != nil {
			return nil, err
		}
		metadata, err := marshalProtectedResourceMetadata(ProtectedResourceMetadata{
			Resource:               opts.OAuthAudience,
			AuthorizationServers:   []string{issuer},
			ScopesSupported:        scopes,
			BearerMethodsSupported: []string{"header"},
		})
		if err != nil {
			return nil, err
		}
		handler.issuer = issuer
		handler.audience = opts.OAuthAudience
		handler.metadataPath = metadataPath
		handler.scopes = scopes
		handler.metadata = metadata
	} else if opts.OAuthIssuer != "" || opts.OAuthAudience != "" || opts.MetadataPath != "" || len(opts.OAuthScopes) > 0 {
		return nil, errors.New("mcpserver: oauth fields are set but oauth is disabled")
	}
	inputs, err := toolInputSchemas(s)
	if err != nil {
		return nil, err
	}
	handler.inputs = inputs
	handler.stream = mcp.NewStreamableHTTPHandler(handler.serverForRequest, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 opts.JSONResponses,
		MaxRequestBodyBytes:          opts.MaxRequestBodyBytes,
		DisableLocalhostProtection:   true,
		PropagateRequestCancellation: true,
	})
	return handler, nil
}

// ProtectedResourceMetadata is the RFC 9728 document served at MetadataPath.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

func marshalProtectedResourceMetadata(metadata ProtectedResourceMetadata) ([]byte, error) {
	body, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("mcpserver: encode protected resource metadata: %w", err)
	}
	return body, nil
}

func validateMetadataPath(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "/") || len(raw) > 512 || hasControlRunes(raw) {
		return "", errors.New("mcpserver: oauth metadata_path must be an absolute path without a query or fragment")
	}
	if strings.ContainsAny(raw, "?#\\\" ") {
		return "", errors.New("mcpserver: oauth metadata_path must be an absolute path without a query or fragment")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("mcpserver: oauth metadata_path must be an absolute path without a query or fragment")
	}
	if raw == "/mcp" || raw == "/health" {
		return "", errors.New("mcpserver: oauth metadata_path must not shadow a transport route")
	}
	return raw, nil
}

func validateScopes(input []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(input))
	for i, scope := range input {
		if scope == "" || scope != strings.TrimSpace(scope) || hasControlRunes(scope) || strings.ContainsAny(scope, " \t\"") {
			return nil, fmt.Errorf("mcpserver: oauth_scopes[%d] must be a nonempty scope token", i)
		}
		if !seen[scope] {
			seen[scope] = true
			out = append(out, scope)
		}
	}
	return out, nil
}

func buildHostPolicy(entries []string) (map[string]bool, map[string]bool, error) {
	anyPort := map[string]bool{}
	withPort := map[string]bool{}
	for i, entry := range entries {
		host, port, ok := canonicalHostPort(entry)
		if !ok {
			return nil, nil, fmt.Errorf("mcpserver: http allowed_hosts[%d] is not a canonical host or host:port", i)
		}
		if port == "" {
			anyPort[host] = true
		} else {
			withPort[net.JoinHostPort(host, port)] = true
		}
	}
	return anyPort, withPort, nil
}

func buildOriginPolicy(entries []string) (map[string]bool, error) {
	out := make(map[string]bool, len(entries))
	for i, entry := range entries {
		origin, ok := canonicalOrigin(entry)
		if !ok {
			return nil, fmt.Errorf("mcpserver: http allowed_origins[%d] must be an absolute http(s) origin", i)
		}
		out[origin] = true
	}
	return out, nil
}

// httpHandler is the incoming boundary. It owns a defensive copy of the C1
// policy, per-principal server clones and the stateless Streamable HTTP
// handler. The base Server stays immutable.
type httpHandler struct {
	server        *Server
	stream        *mcp.StreamableHTTPHandler
	hostsAnyPort  map[string]bool
	hostsWithPort map[string]bool
	origins       map[string]bool
	prefixes      []netip.Prefix
	maxBody       int64

	oauthEnabled bool
	tls          bool
	issuer       string
	audience     string
	metadataPath string
	scopes       []string
	metadata     []byte

	clonesMu sync.Mutex
	clones   map[contract.PrincipalID]*Server
	inputs   map[contract.ToolName]any
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	path := req.URL.Path
	// C1: only the exact health path bypasses the incoming client policy.
	if path != "/health" {
		peer, ok := parsePeerAddress(req.RemoteAddr)
		if !ok {
			forbidden(w)
			return
		}
		if len(h.prefixes) > 0 && !prefixContains(h.prefixes, peer) {
			forbidden(w)
			return
		}
	}
	if !h.hostAllowed(req.Host) {
		forbidden(w)
		return
	}
	if !h.originAllowed(req.Header.Values("Origin")) {
		forbidden(w)
		return
	}
	switch {
	case path == "/health":
		h.serveHealth(w, req)
		return
	case h.oauthEnabled && path == h.metadataPath:
		h.serveMetadata(w, req)
		return
	case path != "/mcp":
		http.NotFound(w, req)
		return
	}
	if h.oauthEnabled {
		principal, missing, err := h.authenticate(req)
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, ErrForbidden) {
				status = http.StatusForbidden
			}
			if status == http.StatusUnauthorized {
				h.writeChallenge(w, req, missing)
			}
			http.Error(w, http.StatusText(status), status)
			return
		}
		req = req.WithContext(withPrincipal(req.Context(), principal))
	} else {
		req = req.WithContext(withPrincipal(req.Context(), Principal{ID: h.server.owner.Principal}))
	}
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	body, ok := h.readBody(w, req)
	if !ok {
		return
	}
	headerEcho, ok := protocolHeaderEcho(req.Header)
	if !ok {
		// Oversized MCP protocol headers would be echoed verbatim by the SDK's
		// -32020 mismatch error, so they are rejected before any dispatch.
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	switch admission := h.server.admitFrameWithEcho(body, headerEcho); admission.kind {
	case frameAdmit, framePassThrough:
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		h.stream.ServeHTTP(w, req)
	case frameRejectMatching:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write(admission.response)
	case frameRejectProtocol:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(admission.response)
	case frameRejectBatch:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write(admission.response)
	default:
		// Opaque capacity rejection: no JSON-RPC response and no SSE headers.
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}
}

// Bounds for MCP protocol headers. The SDK echoes these values into -32020
// errors after admission, so admission must reserve their bytes, and a value
// above the cap cannot be answered inside any sane response budget.
const (
	maxProtocolHeaderValueBytes = 4096
	maxProtocolHeaderTotalBytes = 8192
	maxProtocolHeaderCount      = 64
	maxProtocolHeaderNameBytes  = 256

	// protocolHeaderBase64Prefix and protocolHeaderBase64Suffix wrap an
	// Mcp-Name or Mcp-Param-* value the SDK decodes before comparing it.
	protocolHeaderBase64Prefix = "=?base64?"
	protocolHeaderBase64Suffix = "?="
)

// protocolHeaderEcho measures the bytes every MCP protocol header can add to a
// post-admission -32020 error and rejects values above the transport bounds.
// The SDK JSON-encodes each echoed value inside that error, so the reservation
// is the encoded width, never the raw length: quotes, backslashes and control
// bytes all expand.
func protocolHeaderEcho(header http.Header) (int64, bool) {
	var total int64
	count := 0
	for name, values := range header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "mcp-") {
			continue
		}
		count++
		if count > maxProtocolHeaderCount || len(name) > maxProtocolHeaderNameBytes {
			return 0, false
		}
		nameEcho := jsonEscapedLen(name) + protocolEchoMessageMarginBytes
		for _, value := range values {
			if len(value) > maxProtocolHeaderValueBytes {
				return 0, false
			}
			total += nameEcho + protocolHeaderValueEcho(lower, value)
			if total > maxProtocolHeaderTotalBytes {
				return 0, false
			}
		}
	}
	return total, true
}

// protocolHeaderValueEcho measures one admitted header value as the SDK echoes
// it. Mcp-Method and Mcp-Name are embedded raw inside single quotes, so their
// JSON escape width is the reservation. Mcp-Name and Mcp-Param-* may arrive
// Base64-wrapped and the SDK compares and echoes the decoded name, so both
// widths count. Mcp-Protocol-Version passes through fmt %q before the message
// is JSON encoded, which doubles quotes and backslashes a second time.
func protocolHeaderValueEcho(lowerName, value string) int64 {
	echo := jsonEscapedLen(value)
	switch {
	case lowerName == "mcp-protocol-version":
		if quoted := jsonEscapedLen(strconv.Quote(value)); quoted > echo {
			echo = quoted
		}
	case lowerName == "mcp-name" || strings.HasPrefix(lowerName, "mcp-param-"):
		if decoded, ok := decodeProtocolHeaderValue(value); ok {
			if width := jsonEscapedLen(decoded); width > echo {
				echo = width
			}
		}
	}
	return echo
}

// jsonEscapedLen returns the bytes value occupies inside one JSON string
// encoded by the encoder jsonrpc2.EncodeMessage uses, excluding the enclosing
// quotes. Control bytes become six-byte \u escapes, invalid UTF-8 becomes a
// replacement rune and SetEscapeHTML(false) keeps <, > and & at one byte.
func jsonEscapedLen(value string) int64 {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		// A string cannot fail to encode; keep a conservative bound anyway.
		return int64(len(value))*6 + 2
	}
	// Encode appends one newline; drop it together with the JSON string quotes.
	return int64(buf.Len()) - 3
}

// decodeProtocolHeaderValue mirrors the SDK's =?base64?...?= wrapper decode.
// A value without a complete wrapper is returned unchanged, as the SDK does.
func decodeProtocolHeaderValue(value string) (string, bool) {
	encoded, ok := strings.CutPrefix(value, protocolHeaderBase64Prefix)
	if !ok {
		return value, true
	}
	encoded, ok = strings.CutSuffix(encoded, protocolHeaderBase64Suffix)
	if !ok {
		return value, true
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", false
	}
	return string(decoded), true
}

// readBody bounds the whole serialized request body before any decode. It
// covers Content-Length, chunked and HTTP/2 bodies alike.
func (h *httpHandler) readBody(w http.ResponseWriter, req *http.Request) ([]byte, bool) {
	if req.ContentLength > h.maxBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return nil, false
	}
	defer func() { _ = req.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(req.Body, h.maxBody+1))
	if err != nil {
		http.Error(w, "request body could not be read", http.StatusBadRequest)
		return nil, false
	}
	if int64(len(body)) > h.maxBody {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return body, true
}

func (h *httpHandler) serveHealth(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (h *httpHandler) serveMetadata(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(h.metadata)
}

func (h *httpHandler) authenticate(req *http.Request) (Principal, bool, error) {
	token, ok := bearerToken(req.Header)
	if !ok {
		return Principal{}, true, ErrInvalidToken
	}
	principal, err := h.server.deps.Tokens.Verify(req.Context(), token)
	if err != nil {
		return Principal{}, false, err
	}
	if principal.ID == "" {
		return Principal{}, false, ErrInvalidToken
	}
	return principal, false, nil
}

func (h *httpHandler) writeChallenge(w http.ResponseWriter, req *http.Request, missing bool) {
	params := []string{fmt.Sprintf("resource_metadata=%q", h.metadataURL(req))}
	if len(h.scopes) > 0 {
		params = append(params, fmt.Sprintf("scope=%q", strings.Join(h.scopes, " ")))
	}
	if !missing {
		params = append(params, `error="invalid_token"`)
	}
	w.Header().Set("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
}

func (h *httpHandler) metadataURL(req *http.Request) string {
	scheme := "http"
	if h.tls {
		scheme = "https"
	}
	return scheme + "://" + req.Host + h.metadataPath
}

func (h *httpHandler) hostAllowed(raw string) bool {
	host, port, ok := canonicalHostPort(raw)
	if !ok {
		return false
	}
	if h.hostsAnyPort[host] {
		return true
	}
	if port == "" {
		return false
	}
	return h.hostsWithPort[net.JoinHostPort(host, port)]
}

func (h *httpHandler) originAllowed(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) > 1 {
		return false
	}
	origin, ok := canonicalOrigin(values[0])
	if !ok {
		return false
	}
	return h.origins[origin]
}

func (h *httpHandler) serverForRequest(req *http.Request) *mcp.Server {
	principal, ok := principalFromContext(req.Context())
	if !ok {
		return nil
	}
	if principal.ID == h.server.owner.Principal {
		return h.server.mcp
	}
	h.clonesMu.Lock()
	defer h.clonesMu.Unlock()
	clone, ok := h.clones[principal.ID]
	if !ok {
		clone = h.server.cloneForPrincipal(principal.ID, h.inputs)
		h.clones[principal.ID] = clone
	}
	return clone.mcp
}

func forbidden(w http.ResponseWriter) {
	http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
}
