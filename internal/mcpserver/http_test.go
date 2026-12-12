package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
	"github.com/4q4r/sallyport/internal/toolargs"
)

// httpDeps builds the full dependency set with the shared fake backend and an
// optional token verifier.
func httpDeps(backend *fakeBackend, verifier TokenVerifier) Dependencies {
	return Dependencies{
		SSH:            backend,
		RDP:            rdpPort{backend},
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
		Tokens:         verifier,
	}
}

func httpServer(t *testing.T, deps Dependencies, mutate func(*Options)) *Server {
	t.Helper()
	options := testOptions()
	if mutate != nil {
		mutate(&options)
	}
	server, err := NewServer(options, deps)
	if err != nil {
		t.Fatalf("new http server: %v", err)
	}
	return server
}

func defaultHTTPOptions() HTTPOptions {
	return HTTPOptions{
		Address:             "127.0.0.1:8080",
		AllowedHosts:        []string{"127.0.0.1"},
		AllowedOrigins:      []string{"https://app.example.test"},
		MaxRequestBodyBytes: 4 << 20,
	}
}

func newHTTPHandler(t *testing.T, deps Dependencies, mutate func(*HTTPOptions)) http.Handler {
	t.Helper()
	server := httpServer(t, deps, nil)
	options := defaultHTTPOptions()
	if mutate != nil {
		mutate(&options)
	}
	handler, err := server.HTTPHandler(options)
	if err != nil {
		t.Fatalf("http handler: %v", err)
	}
	return handler
}

// statelessCall builds a 2026-07-28 tools/call request whose per-request
// protocol metadata matches the HTTP header.
func statelessCall(id, tool, arguments string) string {
	return fmt.Sprintf(
		`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":%q,"arguments":%s,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
		id, tool, arguments,
	)
}

const validCallArgs = `{"connection_id":"0123456789abcdef0123456789abcdef"}`

func newStatelessRequest(t *testing.T, method, target, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	return req
}

func readAll(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return body
}

func decodeBody(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode body %q: %v", data, err)
	}
	return decoded
}

func TestHTTPConstructionRejectsWeakBoundaries(t *testing.T) {
	backend := &fakeBackend{t: t}
	verifier := &stubVerifier{principal: Principal{ID: "alice"}}
	server := httpServer(t, httpDeps(backend, verifier), nil)
	for _, tc := range []struct {
		name   string
		mutate func(*HTTPOptions)
	}{
		{"zero body bound", func(o *HTTPOptions) { o.MaxRequestBodyBytes = 0 }},
		{"negative body bound", func(o *HTTPOptions) { o.MaxRequestBodyBytes = -1 }},
		{"empty hosts", func(o *HTTPOptions) { o.AllowedHosts = nil }},
		{"empty origins", func(o *HTTPOptions) { o.AllowedOrigins = nil }},
		{"wildcard host", func(o *HTTPOptions) { o.AllowedHosts = []string{"*"} }},
		{"scheme host", func(o *HTTPOptions) { o.AllowedHosts = []string{"http://127.0.0.1"} }},
		{"malformed origin", func(o *HTTPOptions) { o.AllowedOrigins = []string{"null"} }},
		{"non-loopback trusted-local", func(o *HTTPOptions) { o.Address = "0.0.0.0:8080" }},
		{"network without tls", func(o *HTTPOptions) { o.NetworkEnabled = true; o.OAuthEnabled = true }},
		{"network without oauth", func(o *HTTPOptions) { o.NetworkEnabled = true; o.TLSConfigured = true }},
		{"oauth fields while disabled", func(o *HTTPOptions) { o.OAuthIssuer = "https://issuer.example.test" }},
		{"oauth without issuer", func(o *HTTPOptions) { o.OAuthEnabled = true; o.OAuthAudience = "https://mcp.example.test" }},
		{"oauth without audience", func(o *HTTPOptions) { o.OAuthEnabled = true; o.OAuthIssuer = "https://issuer.example.test" }},
		{"metadata shadows mcp", func(o *HTTPOptions) {
			o.OAuthEnabled = true
			o.OAuthIssuer = "https://issuer.example.test"
			o.OAuthAudience = "https://mcp.example.test"
			o.MetadataPath = "/mcp"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := defaultHTTPOptions()
			tc.mutate(&options)
			if handler, err := server.HTTPHandler(options); err == nil {
				t.Fatalf("weak options were accepted: %+v", handler)
			}
		})
	}

	depsWithoutVerifier := httpDeps(backend, nil)
	serverWithoutVerifier := httpServer(t, depsWithoutVerifier, nil)
	options := defaultHTTPOptions()
	options.NetworkEnabled = true
	options.TLSConfigured = true
	options.OAuthEnabled = true
	options.Address = "10.0.0.5:8080"
	options.OAuthIssuer = "https://issuer.example.test"
	options.OAuthAudience = "https://mcp.example.test"
	if _, err := serverWithoutVerifier.HTTPHandler(options); err == nil {
		t.Fatal("network OAuth without a verifier was accepted")
	}
}

func TestHTTPHealthBypassesOnlyTheIPPolicy(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
		o.ClientIPPrefixes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/health", nil)
	req.RemoteAddr = "198.51.100.9:4444"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200: %s", rec.Code, rec.Body)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/health", nil)
	req.RemoteAddr = "198.51.100.9:4444"
	req.Header.Set("Origin", "https://evil.example.test")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("health with a foreign Origin = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://evil.example.test/health", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("health with a foreign Host = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/health", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /health = %d, want 405", rec.Code)
	}
	if allow := rec.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("POST /health Allow = %q, want GET, HEAD", allow)
	}
}

func TestHTTPRejectsPeerHostAndOriginBeforeAnyTokenOrEffect(t *testing.T) {
	backend := &fakeBackend{t: t}
	verifier := &stubVerifier{principal: Principal{ID: "alice"}}
	handler := newHTTPHandler(t, httpDeps(backend, verifier), func(o *HTTPOptions) {
		o.OAuthEnabled = true
		o.OAuthIssuer = "https://issuer.example.test"
		o.OAuthAudience = "https://mcp.example.test"
		o.ClientIPPrefixes = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	})
	body := statelessCall("1", "rdp_get_system_info", validCallArgs)
	for _, tc := range []struct {
		name    string
		mutate  func(*http.Request)
		status  int
		allowAU bool
	}{
		{
			name: "foreign peer",
			mutate: func(r *http.Request) {
				r.RemoteAddr = "198.51.100.9:5555"
				r.Header.Set("Authorization", "Bearer wrong")
			},
			status: http.StatusForbidden,
		},
		{
			name: "foreign host",
			mutate: func(r *http.Request) {
				r.Host = "evil.example.test"
				r.Header.Set("Authorization", "Bearer wrong")
			},
			status: http.StatusForbidden,
		},
		{
			name: "foreign origin",
			mutate: func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example.test")
				r.Header.Set("Authorization", "Bearer wrong")
			},
			status: http.StatusForbidden,
		},
		{
			name: "duplicate origins",
			mutate: func(r *http.Request) {
				r.Header.Add("Origin", "https://app.example.test")
				r.Header.Add("Origin", "https://app.example.test")
				r.Header.Set("Authorization", "Bearer wrong")
			},
			status: http.StatusForbidden,
		},
		{
			name: "forwarded headers are ignored",
			mutate: func(r *http.Request) {
				r.RemoteAddr = "198.51.100.9:5555"
				r.Header.Set("X-Forwarded-For", "203.0.113.9")
				r.Header.Set("X-Real-IP", "203.0.113.9")
				r.Header.Set("Forwarded", "for=203.0.113.9")
				r.Header.Set("Authorization", "Bearer wrong")
			},
			status: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "rdp_get_system_info")
			tc.mutate(req)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if verifier.calls() != 0 {
				t.Fatalf("token verifier was called %d times for a rejected request", verifier.calls())
			}
			if backend.effectCount() != 0 {
				t.Fatalf("backend effects = %d for a rejected request", backend.effectCount())
			}
		})
	}
}

func TestHTTPMetadataIsExemptFromBearerButNotFromIncomingPolicy(t *testing.T) {
	backend := &fakeBackend{t: t}
	verifier := &stubVerifier{principal: Principal{ID: "alice"}}
	handler := newHTTPHandler(t, httpDeps(backend, verifier), func(o *HTTPOptions) {
		o.OAuthEnabled = true
		o.OAuthIssuer = "https://issuer.example.test/"
		o.OAuthAudience = "https://mcp.example.test"
		o.OAuthScopes = []string{"mcp.read", "mcp.write"}
		o.MetadataPath = "/.well-known/oauth-protected-resource"
	})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/.well-known/oauth-protected-resource", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata status = %d: %s", rec.Code, rec.Body)
	}
	metadata := decodeBody(t, rec.Body.Bytes())
	if metadata["resource"] != "https://mcp.example.test" {
		t.Fatalf("resource = %v", metadata["resource"])
	}
	servers, _ := metadata["authorization_servers"].([]any)
	if len(servers) != 1 || servers[0] != "https://issuer.example.test" {
		t.Fatalf("authorization_servers = %v", metadata["authorization_servers"])
	}
	methods, _ := metadata["bearer_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "header" {
		t.Fatalf("bearer_methods_supported = %v", metadata["bearer_methods_supported"])
	}
	if verifier.calls() != 0 {
		t.Fatal("metadata request consulted the token verifier")
	}

	req = httptest.NewRequest(http.MethodGet, "http://evil.example.test/.well-known/oauth-protected-resource", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("metadata with a foreign Host = %d, want 403", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/.well-known/oauth-protected-resource", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST metadata = %d, want 405", rec.Code)
	}
}

func TestHTTPBearerChallengeAndForbiddenMapping(t *testing.T) {
	backend := &fakeBackend{t: t}
	verifier := &stubVerifier{principal: Principal{ID: "alice"}}
	handler := newHTTPHandler(t, httpDeps(backend, verifier), func(o *HTTPOptions) {
		o.OAuthEnabled = true
		o.OAuthIssuer = "https://issuer.example.test"
		o.OAuthAudience = "https://mcp.example.test"
		o.OAuthScopes = []string{"mcp.read"}
	})
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("1", "rdp_get_system_info", validCallArgs))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	challenge := rec.Header().Get("WWW-Authenticate")
	if !strings.Contains(challenge, `resource_metadata="http://127.0.0.1:8080/.well-known/oauth-protected-resource"`) {
		t.Fatalf("challenge = %q", challenge)
	}
	if !strings.Contains(challenge, `scope="mcp.read"`) {
		t.Fatalf("challenge lacks scope: %q", challenge)
	}
	if strings.Contains(challenge, "invalid_token") {
		t.Fatalf("missing-token challenge must not claim invalid_token: %q", challenge)
	}
	if verifier.calls() != 0 || backend.effectCount() != 0 {
		t.Fatalf("missing token reached verifier=%d effects=%d", verifier.calls(), backend.effectCount())
	}

	verifier.reply(Principal{}, ErrInvalidToken)
	req = newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("2", "rdp_get_system_info", validCallArgs))
	req.Header.Set("Authorization", "Bearer bad")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d, want 401", rec.Code)
	}
	if challenge := rec.Header().Get("WWW-Authenticate"); !strings.Contains(challenge, `error="invalid_token"`) {
		t.Fatalf("invalid-token challenge = %q", challenge)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("invalid token produced %d effects", backend.effectCount())
	}

	verifier.reply(Principal{}, ErrForbidden)
	req = newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("3", "rdp_get_system_info", validCallArgs))
	req.Header.Set("Authorization", "Bearer valid-but-forbidden")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forbidden status = %d, want 403", rec.Code)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("backend effects = %d for rejected tokens", backend.effectCount())
	}
}

func TestHTTPStatelessSinglePostJSONAndSSE(t *testing.T) {
	for _, jsonResponse := range []bool{true, false} {
		t.Run(fmt.Sprintf("json=%v", jsonResponse), func(t *testing.T) {
			backend := &fakeBackend{t: t}
			handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
				o.JSONResponses = jsonResponse
			})
			req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("7", "rdp_get_system_info", validCallArgs))
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "rdp_get_system_info")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
			}
			if jsonResponse {
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Fatalf("content type = %q, want application/json", ct)
				}
			} else if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
				t.Fatalf("content type = %q, want text/event-stream", ct)
			}
			responseBody := rec.Body.String()
			if !strings.Contains(responseBody, `"id":7`) || !strings.Contains(responseBody, `"result"`) {
				t.Fatalf("stateless response = %s", responseBody)
			}
			if session := rec.Header().Get("Mcp-Session-Id"); session != "" {
				t.Fatalf("stateless response issued a session id %q", session)
			}
			if backend.effectCount() != 1 {
				t.Fatalf("effects = %d, want 1", backend.effectCount())
			}
		})
	}
}

func TestHTTPNotificationReturns202WithoutCallHeaders(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), nil)
	body := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202: %s", rec.Code, rec.Body)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("notification produced %d effects", backend.effectCount())
	}
}

func TestHTTPHeaderMismatchIsJSONRPCHeaderMismatch(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), nil)
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("11", "rdp_get_system_info", validCallArgs))
	req.Header.Set("Mcp-Method", "tools/list")
	req.Header.Set("Mcp-Name", "rdp_get_system_info")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type = %q, want application/json", ct)
	}
	response := decodeBody(t, rec.Body.Bytes())
	errorBody, _ := response["error"].(map[string]any)
	if errorBody["code"] != float64(-32020) {
		t.Fatalf("error code = %v, want -32020 (%s)", errorBody["code"], rec.Body)
	}
	if response["id"] != float64(11) {
		t.Fatalf("mismatch response id = %v, want 11", response["id"])
	}
	if backend.effectCount() != 0 {
		t.Fatalf("header mismatch produced %d effects", backend.effectCount())
	}
}

func TestHTTPUnsupportedMethodsAndNoSessionResume(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), nil)
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		req := httptest.NewRequest(method, "http://127.0.0.1:8080/mcp", nil)
		req.RemoteAddr = "203.0.113.9:5555"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /mcp = %d, want 405: %s", method, rec.Code, rec.Body)
		}
		if allow := rec.Header().Get("Allow"); allow != "POST" {
			t.Fatalf("%s /mcp Allow = %q, want POST", method, allow)
		}
	}
	if backend.effectCount() != 0 {
		t.Fatalf("unsupported methods produced %d effects", backend.effectCount())
	}
}

func TestHTTPBodyBoundCoversContentLengthAndChunked(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
		o.MaxRequestBodyBytes = 512
	})
	oversized := statelessCall("9", "rdp_get_system_info", `"`+strings.Repeat("a", 1024)+`"`)
	atLimit := statelessCall("9", "rdp_get_system_info", validCallArgs)
	atLimit += strings.Repeat(" ", 512-len(atLimit))
	if len(atLimit) != 512 {
		t.Fatalf("at-limit body is %d bytes, want 512", len(atLimit))
	}
	for _, tc := range []struct {
		name           string
		contentLength  int64
		body           string
		wantStatusCode int
	}{
		{"content length over", int64(len(oversized)), oversized, http.StatusRequestEntityTooLarge},
		{"chunked over", -1, oversized, http.StatusRequestEntityTooLarge},
		{"content length at limit", int64(len(atLimit)), atLimit, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", tc.body)
			req.ContentLength = tc.contentLength
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "rdp_get_system_info")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if tc.wantStatusCode != 0 {
				if rec.Code != tc.wantStatusCode {
					t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatusCode)
				}
				if rec.Body.Len() != 0 {
					t.Fatalf("oversized rejection wrote a body: %q", rec.Body)
				}
				if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "text/event-stream") {
					t.Fatalf("oversized rejection selected SSE: %q", ct)
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("at-limit status = %d: %s", rec.Code, rec.Body)
			}
		})
	}
	if backend.effectCount() != 1 {
		t.Fatalf("effects = %d, want only the admitted request", backend.effectCount())
	}
}

func TestHTTPBodyBoundAppliesOverHTTP2(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
		o.MaxRequestBodyBytes = 512
	})
	fixture := httptest.NewUnstartedServer(handler)
	fixture.EnableHTTP2 = true
	fixture.StartTLS()
	t.Cleanup(fixture.Close)

	oversized := statelessCall("31", "rdp_get_system_info", `"`+strings.Repeat("a", 1024)+`"`)
	atLimit := statelessCall("32", "rdp_get_system_info", validCallArgs)
	atLimit += strings.Repeat(" ", 512-len(atLimit))
	if len(atLimit) != 512 {
		t.Fatalf("at-limit body is %d bytes, want 512", len(atLimit))
	}
	post := func(t *testing.T, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, fixture.URL+"/mcp", strings.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "rdp_get_system_info")
		resp, err := fixture.Client().Do(req)
		if err != nil {
			t.Fatalf("http2 post: %v", err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.ProtoMajor != 2 {
			t.Fatalf("negotiated protocol = %s, want HTTP/2", resp.Proto)
		}
		return resp
	}

	resp := post(t, oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized http2 status = %d, want 413", resp.StatusCode)
	}
	if body := readAll(t, resp); len(body) != 0 {
		t.Fatalf("oversized http2 rejection wrote a body: %q", body)
	}
	if ct := resp.Header.Get("Content-Type"); strings.Contains(ct, "text/event-stream") {
		t.Fatalf("oversized http2 rejection selected SSE: %q", ct)
	}

	resp = post(t, atLimit)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("at-limit http2 status = %d: %s", resp.StatusCode, readAll(t, resp))
	}
	if backend.effectCount() != 1 {
		t.Fatalf("effects = %d, want only the admitted http2 request", backend.effectCount())
	}
}

func TestHTTPClientIPPrefixesCoverIPv6MappedAndEmptyPeers(t *testing.T) {
	backend := &fakeBackend{t: t}
	body := statelessCall("41", "rdp_get_system_info", validCallArgs)
	for _, tc := range []struct {
		name     string
		prefixes []netip.Prefix
		peer     string
		status   int
	}{
		{"ipv6 allowed", []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}, "[2001:db8::5]:4444", http.StatusOK},
		{"ipv6 outside", []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}, "[2001:db9::5]:4444", http.StatusForbidden},
		{"mapped peer matches ipv4 rule", []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, "[::ffff:203.0.113.9]:4444", http.StatusOK},
		{"ipv4 peer outside v6 rule", []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}, "203.0.113.9:4444", http.StatusForbidden},
		{"empty list adds no ip restriction", nil, "198.51.100.9:4444", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
				o.ClientIPPrefixes = tc.prefixes
			})
			req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", "rdp_get_system_info")
			req.RemoteAddr = tc.peer
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if tc.status == http.StatusForbidden && rec.Body.Len() > 256 {
				t.Fatalf("peer rejection body is not bounded: %d bytes", rec.Body.Len())
			}
		})
	}
	if backend.effectCount() != 3 {
		t.Fatalf("effects = %d, want only the three admitted peers", backend.effectCount())
	}
}

func TestHTTPOversizedEnvelopesHaveZeroEffectsAcrossUploadFamilies(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), func(o *HTTPOptions) {
		o.MaxRequestBodyBytes = 512
	})
	pad := strings.Repeat("a", 1024)
	for _, tool := range []string{
		"ssh_upload_begin",
		"ssh_upload_chunk",
		"ssh_upload_status",
		"ssh_upload_commit",
		"ssh_upload_abort",
		"ssh_jobs_resume",
		"rdp_upload_begin",
		"rdp_upload_chunk",
		"rdp_upload_status",
		"rdp_upload_commit",
		"rdp_upload_abort",
		"rdp_cancel_task",
	} {
		t.Run(tool, func(t *testing.T) {
			body := statelessCall("51", tool, `{"connection_id":"0123456789abcdef0123456789abcdef","padding":"`+pad+`"}`)
			req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
			req.Header.Set("Mcp-Method", "tools/call")
			req.Header.Set("Mcp-Name", tool)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413: %s", rec.Code, rec.Body)
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("oversized rejection wrote a body: %q", rec.Body)
			}
		})
	}
	if backend.effectCount() != 0 {
		t.Fatalf("rejected upload envelopes produced %d effects", backend.effectCount())
	}
}

func TestHTTPRequestCancellationReachesTheHandler(t *testing.T) {
	backend := &fakeBackend{t: t}
	blocking := &httpBlockingRDP{RDP: rdpPort{backend}, started: make(chan struct{}), cancelled: make(chan struct{})}
	server := httpServer(t, Dependencies{
		SSH:            backend,
		RDP:            blocking,
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	}, nil)
	handler, err := server.HTTPHandler(defaultHTTPOptions())
	if err != nil {
		t.Fatalf("http handler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(statelessCall("21", "rdp_get_system_info", validCallArgs))).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "rdp_get_system_info")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(rec, req)
	}()
	select {
	case <-blocking.started:
	case <-time.After(10 * time.Second):
		t.Fatal("tool handler never started")
	}
	cancel()
	select {
	case <-blocking.cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("HTTP request cancellation did not reach the tool handler context")
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("HTTP handler did not return after cancellation")
	}
}

func TestHTTPLiveClientCloseCancelsAdmittedWork(t *testing.T) {
	backend := &fakeBackend{t: t}
	blocking := &httpBlockingRDP{RDP: rdpPort{backend}, started: make(chan struct{}), cancelled: make(chan struct{})}
	server := httpServer(t, Dependencies{
		SSH:            backend,
		RDP:            blocking,
		Results:        backend,
		CommandUploads: backend,
		Targets:        backend,
	}, nil)
	handler, err := server.HTTPHandler(defaultHTTPOptions())
	if err != nil {
		t.Fatalf("http handler: %v", err)
	}
	fixture := httptest.NewServer(handler)
	t.Cleanup(fixture.Close)

	body := statelessCall("61", "rdp_get_system_info", validCallArgs)
	conn, err := net.Dial("tcp", strings.TrimPrefix(fixture.URL, "http://"))
	if err != nil {
		t.Fatalf("dial fixture: %v", err)
	}
	request := fmt.Sprintf(
		"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMcp-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: rdp_get_system_info\r\nContent-Length: %d\r\n\r\n%s",
		len(body), body,
	)
	if _, err := io.WriteString(conn, request); err != nil {
		_ = conn.Close()
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-blocking.started:
	case <-time.After(10 * time.Second):
		_ = conn.Close()
		t.Fatal("tool handler never started over the live HTTP fixture")
	}
	// A real client disconnect is the SSE-close path: the server cancels the
	// request context and the admitted tool call must observe it.
	if err := conn.Close(); err != nil {
		t.Fatalf("close connection: %v", err)
	}
	select {
	case <-blocking.cancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("live client close did not cancel the admitted tool call")
	}
}

// httpBlockingRDP overrides the invoke path so the test can observe handler
// context cancellation. All other RDP methods come from the embedded fake
// backend.
type httpBlockingRDP struct {
	RDP
	started   chan struct{}
	cancelled chan struct{}
	once      sync.Once
}

func (b *httpBlockingRDP) Invoke(ctx context.Context, call contract.Call, request toolargs.RDPRequest) (contract.RDPReply, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	close(b.cancelled)
	return contract.RDPReply{}, ctx.Err()
}

// stubVerifier is a programmable TokenVerifier. It records calls so zero-effect
// tests can prove that policy rejected a request before token verification.
type stubVerifier struct {
	mu        sync.Mutex
	principal Principal
	err       error
	callCount int
}

func (v *stubVerifier) Verify(context.Context, string) (Principal, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.callCount++
	return v.principal, v.err
}

func (v *stubVerifier) reply(principal Principal, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.principal = principal
	v.err = err
}

func (v *stubVerifier) calls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.callCount
}

// httpBudgetHandler builds a handler whose response budget makes admission
// boundaries reachable with the stateless request metadata.
func httpBudgetHandler(t *testing.T, backend *fakeBackend, maxResponse, pageDefault int64) http.Handler {
	t.Helper()
	server := httpServer(t, httpDeps(backend, nil), func(options *Options) {
		options.Limits.Output.MaxResponseBytes = maxResponse
		options.Limits.Output.PageBytesDefault = pageDefault
		options.Limits.Output.PageBytesMax = pageDefault * 2
	})
	handler, err := server.HTTPHandler(defaultHTTPOptions())
	if err != nil {
		t.Fatalf("http budget handler: %v", err)
	}
	return handler
}

// TestHTTPProtocolHeaderCapBoundsHeaderMismatchResponses proves oversized
// protocol headers are rejected before the SDK can echo them into a response
// larger than the budget.
func TestHTTPProtocolHeaderCapBoundsHeaderMismatchResponses(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := httpBudgetHandler(t, backend, 5000, 64)
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("1", "rdp_get_system_info", validCallArgs))
	req.Header.Set("Mcp-Method", strings.Repeat("x", 8000))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized protocol header status = %d, want a bounded rejection: %s", rec.Code, rec.Body)
	}
	if body := rec.Body.Len(); int64(body) > 1024 {
		t.Fatalf("oversized protocol header produced a %d-byte response", body)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("backend effects = %d for oversized protocol headers", backend.effectCount())
	}
}

// TestHTTPHeaderMismatchReserveUsesAdmittedValues reproduces the review probe:
// a 19,000-byte identifier and a 2,000-byte Mcp-Method under a 20,000-byte
// budget. Pre-fix admission reserved a fixed 160-byte protocol error, admitted
// the request, and the SDK wrote a 21,144-byte -32020 over the budget.
func TestHTTPHeaderMismatchReserveUsesAdmittedValues(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := httpBudgetHandler(t, backend, 20000, 64)
	body := `{"jsonrpc":"2.0","id":"` + strings.Repeat("i", 19000) + `","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
	req.Header.Set("Mcp-Method", strings.Repeat("x", 2000))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("mismatch reserved above the budget: status = %d, want 413: %s", rec.Code, rec.Body)
	}
	if int64(rec.Body.Len()) > 20000 {
		t.Fatalf("pre-dispatch rejection is %d bytes, above the 20000-byte budget", rec.Body.Len())
	}
	body2 := decodeBody(t, rec.Body.Bytes())
	errorBody, ok := body2["error"].(map[string]any)
	if !ok {
		t.Fatalf("pre-dispatch rejection is not a JSON-RPC error: %s", rec.Body)
	}
	if code, _ := errorBody["code"].(float64); code != 1001 {
		t.Fatalf("pre-dispatch rejection code = %v, want 1001", errorBody["code"])
	}
	if backend.effectCount() != 0 {
		t.Fatalf("backend effects = %d for an unanswerable header mismatch", backend.effectCount())
	}
}

// TestHTTPHeaderEchoReserveIsolatesTheProtocolError proves the reserve is
// sized from header values even when the success shape is tiny: ping has no
// catalogue or page reserve, so only the 2,000-byte echoed Mcp-Method value can
// push the SDK's mismatch error above the budget.
func TestHTTPHeaderEchoReserveIsolatesTheProtocolError(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := httpBudgetHandler(t, backend, 20000, 64)
	body := `{"jsonrpc":"2.0","id":"` + strings.Repeat("i", 19000) + `","method":"ping"}`
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", body)
	req.Header.Set("Mcp-Method", strings.Repeat("x", 2000))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("echoed protocol header status = %d, want 413: %.200s", rec.Code, rec.Body)
	}
	if int64(rec.Body.Len()) > 20000 {
		t.Fatalf("pre-dispatch rejection is %d bytes, above the 20000-byte budget", rec.Body.Len())
	}
	if code := decodeBody(t, rec.Body.Bytes())["error"].(map[string]any)["code"]; code != float64(1001) {
		t.Fatalf("pre-dispatch rejection code = %v, want 1001", code)
	}
}

// TestHTTPHeaderMismatchWithinBudgetReturnsCanonicalError proves a mismatch
// that does fit is answered by the SDK with the canonical -32020 error.
func TestHTTPHeaderMismatchWithinBudgetReturnsCanonicalError(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := httpBudgetHandler(t, backend, 20000, 64)
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", statelessCall("1", "rdp_get_system_info", validCallArgs))
	req.Header.Set("Mcp-Method", strings.Repeat("x", 1000))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatch status = %d, want 400: %s", rec.Code, rec.Body)
	}
	if int64(rec.Body.Len()) > 20000 {
		t.Fatalf("mismatch response is %d bytes, above the budget", rec.Body.Len())
	}
	body := decodeBody(t, rec.Body.Bytes())
	errorBody, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("mismatch response has no error object: %s", rec.Body)
	}
	if code, _ := errorBody["code"].(float64); code != -32020 {
		t.Fatalf("mismatch code = %v, want -32020", errorBody["code"])
	}
	if backend.effectCount() != 0 {
		t.Fatalf("backend effects = %d for a header mismatch", backend.effectCount())
	}
}

// TestHTTPBatchRejectionIsCanonicalJSON proves a batch request is answered with
// the JSON-RPC invalid-request error and a null identifier, not plain text.
func TestHTTPBatchRejectionIsCanonicalJSON(t *testing.T) {
	backend := &fakeBackend{t: t}
	handler := newHTTPHandler(t, httpDeps(backend, nil), nil)
	req := newStatelessRequest(t, http.MethodPost, "http://127.0.0.1:8080/mcp", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("batch status = %d, want 400: %s", rec.Code, rec.Body)
	}
	if contentType := rec.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("batch content type = %q, want application/json", contentType)
	}
	var envelope struct {
		ID    json.RawMessage `json:"id"`
		Error struct {
			Code int64 `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode batch rejection %q: %v", rec.Body, err)
	}
	if string(envelope.ID) != "null" {
		t.Fatalf("batch rejection id = %s, want null", envelope.ID)
	}
	if envelope.Error.Code != -32600 {
		t.Fatalf("batch rejection code = %d, want -32600", envelope.Error.Code)
	}
	if backend.effectCount() != 0 {
		t.Fatalf("backend effects = %d for a batch request", backend.effectCount())
	}
}
