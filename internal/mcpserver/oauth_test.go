package mcpserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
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
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
	}
}

func ecJWK(key *ecdsa.PrivateKey, kid string) map[string]any {
	return ecJWKFor(key, kid, "ES256", "P-256")
}

func ecJWKFor(key *ecdsa.PrivateKey, kid, alg, crv string) map[string]any {
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	width := (key.Curve.Params().BitSize + 7) / 8
	// Uncompressed point: 0x04 || X || Y, each coordinate padded to the width.
	return map[string]any{
		"kty": "EC",
		"kid": kid,
		"use": "sig",
		"alg": alg,
		"crv": crv,
		"x":   base64.RawURLEncoding.EncodeToString(raw[1 : 1+width]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[1+width:]),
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
	return signEC(t, key, "ES256", crypto.SHA256, kid, claims)
}

// signEC emits the RS || S signature form RFC 7518 section 3.4 requires, with
// each coordinate padded to the curve width.
func signEC(t *testing.T, key *ecdsa.PrivateKey, alg string, hash crypto.Hash, kid string, claims map[string]any) string {
	t.Helper()
	header := encodeSegment(t, map[string]any{"alg": alg, "typ": "JWT", "kid": kid})
	payload := encodeSegment(t, claims)
	signingInput := header + "." + payload
	hasher := hash.New()
	hasher.Write([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hasher.Sum(nil))
	if err != nil {
		t.Fatalf("sign %s: %v", alg, err)
	}
	width := (key.Curve.Params().BitSize + 7) / 8
	signature := make([]byte, 2*width)
	r.FillBytes(signature[:width])
	s.FillBytes(signature[width:])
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

// claimsAt builds claims valid at the supplied clock instead of wall time.
func claimsAt(clock contract.Clock) map[string]any {
	claims := defaultClaims()
	claims["exp"] = clock.Now().Add(5 * time.Minute).Unix()
	claims["nbf"] = clock.Now().Add(-time.Minute).Unix()
	return claims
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

// TestOAuthVerifierAcceptsRawECDSAForEveryCurve proves the verifier consumes the
// raw R||S form RFC 7518 section 3.4 requires for every supported EC algorithm.
func TestOAuthVerifierAcceptsRawECDSAForEveryCurve(t *testing.T) {
	for _, tc := range []struct {
		name  string
		crv   string
		alg   string
		curve elliptic.Curve
		hash  crypto.Hash
	}{
		{"ES256", "P-256", "ES256", elliptic.P256(), crypto.SHA256},
		{"ES384", "P-384", "ES384", elliptic.P384(), crypto.SHA384},
		{"ES512", "P-521", "ES512", elliptic.P521(), crypto.SHA512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("generate %s key: %v", tc.name, err)
			}
			fixture := newJWKSFixture(t, ecJWKFor(key, "e1", tc.alg, tc.crv))
			verifier := newTestVerifier(t, fixture, nil, nil)
			token := signEC(t, key, tc.alg, tc.hash, "e1", defaultClaims())
			principal, err := verifier.Verify(context.Background(), token)
			if err != nil {
				t.Fatalf("verify %s raw signature: %v", tc.name, err)
			}
			if principal.ID != "alice" {
				t.Fatalf("%s principal = %q, want alice", tc.name, principal.ID)
			}
		})
	}
}

// TestOAuthVerifierRejectsASN1ECDSASignatures proves the legacy DER encoding is
// not accepted as a JOSE signature.
func TestOAuthVerifierRejectsASN1ECDSASignatures(t *testing.T) {
	key := generateECKey(t)
	fixture := newJWKSFixture(t, ecJWK(key, "e1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	claims := defaultClaims()
	header := encodeSegment(t, map[string]any{"alg": "ES256", "typ": "JWT", "kid": "e1"})
	payload := encodeSegment(t, claims)
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign asn1: %v", err)
	}
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ASN.1 signature error = %v, want ErrInvalidToken", err)
	}
}

// TestOAuthVerifierRejectsMalformedRawECDSASignatures covers the exact-length
// requirement for raw signatures.
func TestOAuthVerifierRejectsMalformedRawECDSASignatures(t *testing.T) {
	key := generateECKey(t)
	fixture := newJWKSFixture(t, ecJWK(key, "e1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	valid := signEC(t, key, "ES256", crypto.SHA256, "e1", defaultClaims())
	for _, mutate := range []struct {
		name  string
		token func(string) string
	}{
		{"truncated", func(token string) string { return token[:len(token)-4] }},
		{"extended", func(token string) string { return token + "AAAA" }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			if _, err := verifier.Verify(context.Background(), mutate.token(valid)); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("%s signature error = %v, want ErrInvalidToken", mutate.name, err)
			}
		})
	}
}

// TestVerifySignatureAcceptsRFC7515ES256Vector pins the standard JOSE example
// from RFC 7515 appendix A.3 and proves DER is not accepted for the same key.
func TestVerifySignatureAcceptsRFC7515ES256Vector(t *testing.T) {
	x, err := base64.RawURLEncoding.DecodeString("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
	if err != nil {
		t.Fatalf("decode x: %v", err)
	}
	y, err := base64.RawURLEncoding.DecodeString("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
	if err != nil {
		t.Fatalf("decode y: %v", err)
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1:33], x)
	copy(point[33:], y)
	publicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatalf("parse uncompressed key: %v", err)
	}
	signingInput := []byte("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ")
	signature, err := base64.RawURLEncoding.DecodeString("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("RFC 7515 signature length = %d, want 64", len(signature))
	}
	alg, err := signingAlgorithm("ES256")
	if err != nil {
		t.Fatalf("algorithm: %v", err)
	}
	keys := []verificationKey{{ec: publicKey}}
	if !verifySignature(keys, alg, signingInput, signature) {
		t.Fatal("RFC 7515 ES256 vector was rejected")
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatalf("marshal DER: %v", err)
	}
	if verifySignature(keys, alg, signingInput, der) {
		t.Fatal("DER-encoded signature was accepted for the RFC 7515 vector")
	}
}

// TestOAuthVerifierRejectsStringNumericDates proves exp and nbf must be JSON
// numbers, never JSON strings that json.Number would otherwise accept.
func TestOAuthVerifierRejectsStringNumericDates(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	verifier := newTestVerifier(t, fixture, nil, nil)
	for _, tc := range []struct {
		name   string
		claims func() map[string]any
	}{
		{"string exp", func() map[string]any {
			claims := defaultClaims()
			claims["exp"] = "1900000000"
			return claims
		}},
		{"string nbf", func() map[string]any {
			claims := defaultClaims()
			claims["nbf"] = "1600000000"
			return claims
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := signRS256(t, key, "k1", tc.claims())
			if _, err := verifier.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("%s error = %v, want ErrInvalidToken", tc.name, err)
			}
		})
	}
}

// TestJWKSFetchIsSingleFlightAndBackedOff proves concurrent failures share one
// fetch and that a bounded backoff suppresses the retry stampede.
func TestJWKSFetchIsSingleFlightAndBackedOff(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t)
	fixture.failStatus = http.StatusInternalServerError
	clock := newOAuthTestClock()
	verifier := newTestVerifier(t, fixture, nil, clock)
	token := signRS256(t, key, "k1", claimsAt(clock))
	const callers = 8
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := verifier.Verify(context.Background(), token)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("verification succeeded against a failing JWKS endpoint")
		}
	}
	if hits := fixture.hits.Load(); hits != 1 {
		t.Fatalf("concurrent failures fetched JWKS %d times, want 1", hits)
	}
	if _, err := verifier.Verify(context.Background(), token); err == nil {
		t.Fatal("verification succeeded inside the failure backoff")
	}
	if hits := fixture.hits.Load(); hits != 1 {
		t.Fatalf("request inside backoff fetched JWKS %d times, want 1 total", hits)
	}
	clock.advance(2 * time.Second)
	if _, err := verifier.Verify(context.Background(), token); err == nil {
		t.Fatal("verification succeeded after the backoff with no keys")
	}
	if hits := fixture.hits.Load(); hits != 2 {
		t.Fatalf("request after backoff fetched JWKS %d times, want 2", hits)
	}
}

// TestJWKSBackoffKeepsLastGoodKeys proves a failed refresh does not discard
// trusted keys and that the retry is rate-limited.
func TestJWKSBackoffKeepsLastGoodKeys(t *testing.T) {
	key := generateRSAKey(t)
	fixture := newJWKSFixture(t, rsaJWK(key, "k1"))
	clock := newOAuthTestClock()
	verifier := newTestVerifier(t, fixture, nil, clock)
	token := signRS256(t, key, "k1", claimsAt(clock))
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("initial verification: %v", err)
	}
	fixture.mu.Lock()
	fixture.failStatus = http.StatusInternalServerError
	fixture.mu.Unlock()
	clock.advance(2 * time.Minute)
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verification with last good keys during a failed refresh: %v", err)
	}
	if hits := fixture.hits.Load(); hits != 2 {
		t.Fatalf("expired cache fetched JWKS %d times, want 2", hits)
	}
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verification inside the failure backoff: %v", err)
	}
	if hits := fixture.hits.Load(); hits != 2 {
		t.Fatalf("backoff retried JWKS fetch: %d hits, want 2", hits)
	}
	clock.advance(time.Second)
	if _, err := verifier.Verify(context.Background(), token); err != nil {
		t.Fatalf("verification after backoff elapsed: %v", err)
	}
	if hits := fixture.hits.Load(); hits != 3 {
		t.Fatalf("post-backoff verification fetched %d times, want 3", hits)
	}
}

// TestJWKSRedirectIsRefused proves a JWKS redirect is not followed, so the
// configured https/no-userinfo invariant holds at fetch time.
func TestJWKSRedirectIsRefused(t *testing.T) {
	attacker := generateRSAKey(t)
	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{rsaJWK(attacker, "evil")}})
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	opts := VerifierOptions{
		Issuer:        oauthTestIssuer,
		Audience:      oauthTestAudience,
		JWKSURL:       redirector.URL,
		Mappings:      []PrincipalMapping{{Issuer: oauthTestIssuer, Subject: "alice", Principal: "alice"}},
		MaxTokenBytes: 16 << 10,
		MaxJWKSBytes:  1 << 20,
	}
	verifier, err := NewOAuthVerifier(opts, redirector.Client(), newOAuthTestClock())
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	token := signRS256(t, attacker, "evil", defaultClaims())
	if _, err := verifier.Verify(context.Background(), token); err == nil {
		t.Fatal("redirected JWKS was followed and substituted keys verified a token")
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("redirect target was fetched %d times, want 0", hits)
	}
}
