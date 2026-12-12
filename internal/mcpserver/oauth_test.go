package mcpserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

const (
	oauthTestIssuer   = "https://issuer.example.test"
	oauthTestAudience = "https://mcp.example.test"
)

// oauthTestClock is a manually advanced clock for JWKS TTL tests.
type oauthTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func newOAuthTestClock() *oauthTestClock {
	return &oauthTestClock{now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
}

func (c *oauthTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *oauthTestClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *oauthTestClock) NewTimer(time.Duration) contract.Timer { return oauthNeverTimer{} }

type oauthNeverTimer struct{}

func (oauthNeverTimer) C() <-chan time.Time { return nil }
func (oauthNeverTimer) Stop() bool          { return false }

func generateRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return key
}

func generateECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	return key
}

func rsaJWK(key *rsa.PrivateKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}
}

func ecJWK(key *ecdsa.PrivateKey, kid string) map[string]any {
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	// Uncompressed point: 0x04 || X || Y, each coordinate padded to 32 bytes.
	return map[string]any{
		"kty": "EC",
		"kid": kid,
		"use": "sig",
		"alg": "ES256",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
}

func encodeSegment(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal segment: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := encodeSegment(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload := encodeSegment(t, claims)
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign rs256: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := encodeSegment(t, map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload := encodeSegment(t, claims)
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign es256: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

type jwksFixture struct {
	server     *httptest.Server
	hits       *atomic.Int64
	cacheAge   string
	failStatus int
	keys       []map[string]any
	mu         sync.Mutex
}

func newJWKSFixture(t *testing.T, keys ...map[string]any) *jwksFixture {
	t.Helper()
	fixture := &jwksFixture{hits: new(atomic.Int64), keys: keys, cacheAge: "60"}
	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fixture.hits.Add(1)
		fixture.mu.Lock()
		status := fixture.failStatus
		keys := append([]map[string]any(nil), fixture.keys...)
		cacheAge := fixture.cacheAge
		fixture.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		if cacheAge != "" {
			w.Header().Set("Cache-Control", "max-age="+cacheAge)
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(fixture.server.Close)
	return fixture
}

func (f *jwksFixture) setKeys(keys ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func defaultClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":   oauthTestIssuer,
		"aud":   oauthTestAudience,
		"sub":   "alice",
		"exp":   now.Add(5 * time.Minute).Unix(),
		"nbf":   now.Add(-time.Minute).Unix(),
		"scope": "mcp.read mcp.write",
	}
}

func newTestVerifier(t *testing.T, fixture *jwksFixture, mutate func(*VerifierOptions), clock contract.Clock) *OAuthVerifier {
	t.Helper()
	opts := VerifierOptions{
		Issuer:         oauthTestIssuer,
		Audience:       oauthTestAudience,
		JWKSURL:        fixture.server.URL,
		RequiredScopes: []string{"mcp.read"},
		Mappings: []PrincipalMapping{
			{Issuer: oauthTestIssuer, Subject: "alice", Principal: "alice"},
		},
		MaxTokenBytes: 16 << 10,
		MaxJWKSBytes:  1 << 20,
	}
	if mutate != nil {
		mutate(&opts)
	}
	verifier, err := NewOAuthVerifier(opts, fixture.server.Client(), clock)
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	return verifier
}

func TestOAuthVerifierConstructionRejectsWeakConfiguration(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	for _, tc := range []struct {
		name   string
		mutate func(*VerifierOptions)
	}{
		{"empty issuer", func(o *VerifierOptions) { o.Issuer = "" }},
		{"plaintext non-loopback issuer", func(o *VerifierOptions) { o.Issuer = "http://issuer.example.test" }},
		{"issuer with userinfo", func(o *VerifierOptions) { o.Issuer = "https://user@issuer.example.test" }},
		{"empty audience", func(o *VerifierOptions) { o.Audience = "" }},
		{"zero token bound", func(o *VerifierOptions) { o.MaxTokenBytes = 0 }},
		{"negative token bound", func(o *VerifierOptions) { o.MaxTokenBytes = -1 }},
		{"zero jwks bound", func(o *VerifierOptions) { o.MaxJWKSBytes = 0 }},
		{"no mappings", func(o *VerifierOptions) { o.Mappings = nil }},
		{"bad mapping principal", func(o *VerifierOptions) {
			o.Mappings = []PrincipalMapping{{Issuer: oauthTestIssuer, Subject: "alice", Principal: "bad id"}}
		}},
		{"duplicate mapping", func(o *VerifierOptions) {
			o.Mappings = []PrincipalMapping{
				{Issuer: oauthTestIssuer, Subject: "alice", Principal: "alice"},
				{Issuer: oauthTestIssuer, Subject: "alice", Principal: "bob"},
			}
		}},
		{"empty scope token", func(o *VerifierOptions) { o.RequiredScopes = []string{"mcp.read", ""} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := VerifierOptions{
				Issuer:         oauthTestIssuer,
				Audience:       oauthTestAudience,
				JWKSURL:        fixture.server.URL,
				RequiredScopes: []string{"mcp.read"},
				Mappings: []PrincipalMapping{
					{Issuer: oauthTestIssuer, Subject: "alice", Principal: "alice"},
				},
				MaxTokenBytes: 16 << 10,
				MaxJWKSBytes:  1 << 20,
			}
			tc.mutate(&opts)
			if _, err := NewOAuthVerifier(opts, fixture.server.Client(), nil); err == nil {
				t.Fatalf("weak configuration accepted: %+v", opts)
			}
		})
	}
}

func TestOAuthVerifierAcceptsAVerifiedRS256Token(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	token := signRS256(t, key, "k1", defaultClaims())
	principal, err := verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if principal.ID != "alice" || principal.Issuer != oauthTestIssuer || principal.Subject != "alice" {
		t.Fatalf("principal = %+v", principal)
	}
	if len(principal.Scopes) != 2 || principal.Scopes[0] != "mcp.read" || principal.Scopes[1] != "mcp.write" {
		t.Fatalf("scopes = %v, want sorted union", principal.Scopes)
	}
	if fixture.hits.Load() != 1 {
		t.Fatalf("jwks fetches = %d, want 1", fixture.hits.Load())
	}
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("second verify: %v", err)
	}
	if fixture.hits.Load() != 1 {
		t.Fatalf("cached jwks was refetched: %d", fixture.hits.Load())
	}
}

func TestOAuthVerifierAcceptsES256AndAudienceArrays(t *testing.T) {
	key := generateECKey(t)
	fixture := newJWKSFixture(t, ecJWK(key, "e1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	claims := defaultClaims()
	claims["aud"] = []string{"other-audience", oauthTestAudience}
	token := signES256(t, key, "e1", claims)
	principal, err := verifier.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("verify es256: %v", err)
	}
	if principal.ID != "alice" {
		t.Fatalf("principal = %+v", principal)
	}
}

func TestOAuthVerifierRejectsUntrustedTokens(t *testing.T) {
	key := generateRSAKey(t)
	foreign := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	now := time.Now()

	for _, tc := range []struct {
		name   string
		token  func() string
		reason string
	}{
		{"wrong issuer", func() string {
			claims := defaultClaims()
			claims["iss"] = "https://evil.example.test"
			return signRS256(t, key, "k1", claims)
		}, "issuer"},
		{"wrong audience", func() string {
			claims := defaultClaims()
			claims["aud"] = "https://other.example.test"
			return signRS256(t, key, "k1", claims)
		}, "audience"},
		{"expired", func() string {
			claims := defaultClaims()
			claims["exp"] = now.Add(-time.Minute).Unix()
			return signRS256(t, key, "k1", claims)
		}, "expiry"},
		{"not yet valid", func() string {
			claims := defaultClaims()
			claims["nbf"] = now.Add(time.Hour).Unix()
			return signRS256(t, key, "k1", claims)
		}, "not-before"},
		{"missing expiry", func() string {
			claims := defaultClaims()
			delete(claims, "exp")
			return signRS256(t, key, "k1", claims)
		}, "expiry"},
		{"foreign signature", func() string {
			return signRS256(t, foreign, "k1", defaultClaims())
		}, "signature"},
		{"tampered payload", func() string {
			token := signRS256(t, key, "k1", defaultClaims())
			parts := strings.Split(token, ".")
			claims := defaultClaims()
			claims["sub"] = "mallory"
			parts[1] = encodeSegment(t, claims)
			return strings.Join(parts, ".")
		}, "signature"},
		{"unsupported algorithm", func() string {
			header := encodeSegment(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": "k1"})
			payload := encodeSegment(t, defaultClaims())
			return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString([]byte("signature"))
		}, "algorithm"},
		{"unsecured token", func() string {
			header := encodeSegment(t, map[string]any{"alg": "none", "typ": "JWT"})
			payload := encodeSegment(t, defaultClaims())
			return header + "." + payload + "."
		}, "algorithm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier.Verify(context.Background(), tc.token())
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("error = %v, want ErrInvalidToken (%s)", err, tc.reason)
			}
		})
	}
}

func TestOAuthVerifierMapsOnlyConfiguredIdentitiesAndScopes(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	verifier := newTestVerifier(t, fixture, nil, nil)

	claims := defaultClaims()
	claims["sub"] = "bob"
	if _, err := verifier.Verify(context.Background(), signRS256(t, key, "k1", claims)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unmapped subject error = %v, want ErrForbidden", err)
	}

	claims = defaultClaims()
	claims["scope"] = "mcp.write"
	if _, err := verifier.Verify(context.Background(), signRS256(t, key, "k1", claims)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("missing scope error = %v, want ErrForbidden", err)
	}

	claims = defaultClaims()
	delete(claims, "scope")
	claims["scp"] = []string{"mcp.read", "mcp.write"}
	principal, err := verifier.Verify(context.Background(), signRS256(t, key, "k1", claims))
	if err != nil {
		t.Fatalf("scp array verify: %v", err)
	}
	if len(principal.Scopes) != 2 || principal.Scopes[0] != "mcp.read" {
		t.Fatalf("scp scopes = %v", principal.Scopes)
	}
}

func TestOAuthVerifierSelectsKeysByKeyID(t *testing.T) {
	first := generateRSAKey(t)
	second := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(first, "k1"), rsaJWK(second, "k2"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	principal, err := verifier.Verify(context.Background(), signRS256(t, second, "k2", defaultClaims()))
	if err != nil {
		t.Fatalf("verify with second kid: %v", err)
	}
	if principal.ID != "alice" {
		t.Fatalf("principal = %+v", principal)
	}
	if _, err := verifier.Verify(context.Background(), signRS256(t, second, "missing", defaultClaims())); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown kid error = %v, want ErrInvalidToken", err)
	}
}

func TestOAuthVerifierRefreshesJWKSAfterTheCacheExpires(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	clock := newOAuthTestClock()
	verifier := newTestVerifier(t, fixture, nil, clock)
	claims := defaultClaims()
	claims["exp"] = clock.Now().Add(time.Hour).Unix()
	claims["nbf"] = clock.Now().Add(-time.Minute).Unix()
	token := signRS256(t, key, "k1", claims)
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if fixture.hits.Load() != 1 {
		t.Fatalf("first fetch count = %d", fixture.hits.Load())
	}
	// Push the token exp far out so the clock advance does not expire it.
	claims = defaultClaims()
	claims["exp"] = clock.Now().Add(24 * time.Hour).Unix()
	claims["nbf"] = clock.Now().Add(-time.Minute).Unix()
	token = signRS256(t, key, "k1", claims)
	clock.advance(2 * time.Minute)
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verify after expiry of the jwks cache: %v", err)
	}
	if fixture.hits.Load() != 2 {
		t.Fatalf("jwks was not refreshed after max-age: %d fetches", fixture.hits.Load())
	}
}

func TestOAuthVerifierBoundsAndEndpointFailuresAreErrors(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	token := signRS256(t, key, "k1", defaultClaims())

	t.Run("token bound", func(t *testing.T) {
		verifier := newTestVerifier(t, fixture, func(o *VerifierOptions) {
			o.MaxTokenBytes = int64(len(token) - 1)
		}, nil)
		if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("oversized token error = %v", err)
		}
	})
	t.Run("jwks bound", func(t *testing.T) {
		verifier := newTestVerifier(t, fixture, func(o *VerifierOptions) {
			o.MaxJWKSBytes = 16
		}, nil)
		if _, err := verifier.Verify(context.Background(), token); err == nil {
			t.Fatal("oversized jwks document was accepted")
		}
	})
	t.Run("jwks endpoint failure", func(t *testing.T) {
		failing := newJWKSFixture(t, rsaJWK(key, "k1"))
		failing.failStatus = http.StatusInternalServerError
		verifier := newTestVerifier(t, failing, nil, nil)
		if _, err := verifier.Verify(context.Background(), token); err == nil {
			t.Fatal("jwks endpoint failure was accepted")
		}
	})
	t.Run("malformed jwks", func(t *testing.T) {
		malformed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[{"kty":"oct","k":"AAAA"}]}`))
		}))
		t.Cleanup(malformed.Close)
		verifier := newTestVerifier(t, &jwksFixture{server: malformed, hits: new(atomic.Int64)}, nil, nil)
		if _, err := verifier.Verify(context.Background(), token); err == nil {
			t.Fatal("jwks without a usable key was accepted")
		}
	})
}

func TestOAuthVerifierTrimsOneConfiguredIssuerSlash(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	verifier := newTestVerifier(t, fixture, func(o *VerifierOptions) {
		o.Issuer = oauthTestIssuer + "/"
		o.Mappings = []PrincipalMapping{{Issuer: oauthTestIssuer + "/", Subject: "alice", Principal: "alice"}}
	}, nil)
	if _, err := verifier.Verify(context.Background(), signRS256(t, key, "k1", defaultClaims())); err != nil {
		t.Fatalf("issuer slash normalization: %v", err)
	}
}
