package mcpserver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/4q4r/sallyport/internal/contract"
)

var (
	// ErrInvalidToken marks a token this verifier cannot trust: malformed,
	// unsigned, wrong issuer/audience, outside its validity window, or not
	// signed by a trusted key. The HTTP boundary answers 401.
	ErrInvalidToken = errors.New("oauth: invalid token")
	// ErrForbidden marks a cryptographically valid token whose verified
	// identity or scopes do not grant access. The HTTP boundary answers 403.
	ErrForbidden = errors.New("oauth: forbidden")
)

const (
	minRSAKeyBits      = 2048
	maxJWKSKeys        = 64
	defaultJWKSTTL     = 5 * time.Minute
	minJWKSTTL         = 30 * time.Second
	maxJWKSTTL         = time.Hour
	minJWKSRefreshGap  = 30 * time.Second
	maxJWKSBackoff     = 30 * time.Second
	defaultJWKSTimeout = 10 * time.Second
)

// PrincipalMapping binds one verified issuer/subject pair to a product
// principal. Matching is exact on the configured issuer and the token subject.
type PrincipalMapping struct {
	Issuer    string
	Subject   string
	Principal contract.PrincipalID
}

// VerifierOptions are trusted operator configuration for the OAuth resource
// server. Every value comes from configuration, never from a request.
type VerifierOptions struct {
	Issuer         string
	Audience       string
	JWKSURL        string
	RequiredScopes []string
	Mappings       []PrincipalMapping
	MaxTokenBytes  int64
	MaxJWKSBytes   int64
}

// OAuthVerifier verifies JWT bearer tokens against one trusted issuer and a
// cached, byte-bounded JWKS document. It never accepts a caller-provided
// issuer, key or identity.
type OAuthVerifier struct {
	opts   VerifierOptions
	client *http.Client
	clock  contract.Clock

	mu            sync.Mutex
	keys          []verificationKey
	refreshedAt   time.Time
	expiresAt     time.Time
	lastFailureAt time.Time
	failures      int
	flight        *jwksFlight
}

// jwksFlight is the single in-progress JWKS fetch shared by concurrent
// verifications. Waiters block on done and then re-read the verified state.
type jwksFlight struct {
	done chan struct{}
}

// verificationKey is one parsed public signing key from the JWKS document.
type verificationKey struct {
	kid string
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

// NewOAuthVerifier validates trusted configuration and returns a verifier.
// Empty or insecure configuration fails construction instead of silently
// weakening the resource server.
func NewOAuthVerifier(opts VerifierOptions, client *http.Client, clock contract.Clock) (*OAuthVerifier, error) {
	issuer, err := secureIssuer("oauth issuer", opts.Issuer)
	if err != nil {
		return nil, err
	}
	opts.Issuer = issuer
	if opts.Audience == "" || opts.Audience != strings.TrimSpace(opts.Audience) || hasControlRunes(opts.Audience) {
		return nil, errors.New("oauth: audience must be nonempty without surrounding whitespace or control characters")
	}
	if err := validateSecureHTTPURL("oauth jwks_url", opts.JWKSURL); err != nil {
		return nil, err
	}
	if opts.MaxTokenBytes <= 0 {
		return nil, errors.New("oauth: max_token_bytes must be positive")
	}
	if opts.MaxJWKSBytes <= 0 {
		return nil, errors.New("oauth: max_jwks_bytes must be positive")
	}
	seenScopes := map[string]bool{}
	scopes := make([]string, 0, len(opts.RequiredScopes))
	for i, scope := range opts.RequiredScopes {
		if scope == "" || hasControlRunes(scope) || strings.ContainsAny(scope, " \t\"") {
			return nil, fmt.Errorf("oauth: required_scopes[%d] must be a nonempty scope token", i)
		}
		if !seenScopes[scope] {
			seenScopes[scope] = true
			scopes = append(scopes, scope)
		}
	}
	opts.RequiredScopes = scopes
	if len(opts.Mappings) == 0 {
		return nil, errors.New("oauth: at least one principal mapping is required")
	}
	mappings := make([]PrincipalMapping, 0, len(opts.Mappings))
	seenMappings := map[string]bool{}
	for i, mapping := range opts.Mappings {
		mappingIssuer, err := secureIssuer(fmt.Sprintf("oauth mappings[%d].issuer", i), mapping.Issuer)
		if err != nil {
			return nil, err
		}
		if mapping.Subject == "" || hasControlRunes(mapping.Subject) {
			return nil, fmt.Errorf("oauth: mappings[%d].subject must be nonempty", i)
		}
		if !validPrincipalIdentifier(string(mapping.Principal)) {
			return nil, fmt.Errorf("oauth: mappings[%d].principal must be a bounded identifier", i)
		}
		identity := mappingIssuer + "\x00" + mapping.Subject
		if seenMappings[identity] {
			return nil, fmt.Errorf("oauth: mappings[%d] duplicates an existing issuer/subject mapping", i)
		}
		seenMappings[identity] = true
		mappings = append(mappings, PrincipalMapping{
			Issuer:    mappingIssuer,
			Subject:   mapping.Subject,
			Principal: mapping.Principal,
		})
	}
	opts.Mappings = mappings
	if client == nil {
		client = &http.Client{Timeout: defaultJWKSTimeout}
	}
	// A JWKS redirect would leave the configured https/no-userinfo endpoint and
	// could substitute attacker keys. Refuse redirects for caller-supplied and
	// default clients alike.
	cloned := *client
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	client = &cloned
	if clock == nil {
		clock = systemClock{}
	}
	return &OAuthVerifier{opts: opts, client: client, clock: clock}, nil
}

// Verify checks one bearer token. The returned Principal carries the mapped
// product identity and the token's verified scope union.
func (v *OAuthVerifier) Verify(ctx context.Context, token string) (Principal, error) {
	if v == nil {
		return Principal{}, errors.New("oauth: verifier is not constructed")
	}
	if token == "" || int64(len(token)) > v.opts.MaxTokenBytes {
		return Principal{}, fmt.Errorf("%w: token is empty or exceeds the configured bound", ErrInvalidToken)
	}
	segments := strings.Split(token, ".")
	if len(segments) != 3 || segments[0] == "" || segments[1] == "" || segments[2] == "" {
		return Principal{}, fmt.Errorf("%w: token is not a compact JWS", ErrInvalidToken)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: token header is not base64url", ErrInvalidToken)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(segments[1])
	if err != nil {
		return Principal{}, fmt.Errorf("%w: token payload is not base64url", ErrInvalidToken)
	}
	signature, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil || len(signature) == 0 {
		return Principal{}, fmt.Errorf("%w: token signature is not base64url", ErrInvalidToken)
	}
	var header tokenHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return Principal{}, fmt.Errorf("%w: token header is not JSON", ErrInvalidToken)
	}
	algorithm, err := signingAlgorithm(header.Algorithm)
	if err != nil {
		return Principal{}, err
	}
	if header.Critical != "" {
		return Principal{}, fmt.Errorf("%w: critical header parameters are not supported", ErrInvalidToken)
	}
	if header.Type != "" && header.Type != "JWT" && header.Type != "at+jwt" {
		return Principal{}, fmt.Errorf("%w: unsupported token type", ErrInvalidToken)
	}
	var claims tokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Principal{}, fmt.Errorf("%w: token claims are not JSON", ErrInvalidToken)
	}
	keys, err := v.verificationKeys(ctx, header.KeyID, algorithm.jose)
	if err != nil {
		return Principal{}, err
	}
	signingInput := []byte(segments[0] + "." + segments[1])
	if !verifySignature(keys, algorithm, signingInput, signature) {
		return Principal{}, fmt.Errorf("%w: signature does not verify against a trusted key", ErrInvalidToken)
	}
	if claims.Issuer != v.opts.Issuer {
		return Principal{}, fmt.Errorf("%w: untrusted issuer", ErrInvalidToken)
	}
	if !audienceContains(claims.Audience, v.opts.Audience) {
		return Principal{}, fmt.Errorf("%w: token audience does not include the resource", ErrInvalidToken)
	}
	now := numericSeconds(v.clock.Now())
	expires, err := numericDate(claims.Expires)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: invalid expiry claim", ErrInvalidToken)
	}
	if now >= expires {
		return Principal{}, fmt.Errorf("%w: token is expired", ErrInvalidToken)
	}
	if len(claims.NotBefore) != 0 {
		notBefore, err := numericDate(claims.NotBefore)
		if err != nil {
			return Principal{}, fmt.Errorf("%w: invalid not-before claim", ErrInvalidToken)
		}
		if now < notBefore {
			return Principal{}, fmt.Errorf("%w: token is not valid yet", ErrInvalidToken)
		}
	}
	if claims.Subject == "" || hasControlRunes(claims.Subject) {
		return Principal{}, fmt.Errorf("%w: token subject is missing", ErrInvalidToken)
	}
	granted := scopeUnion(claims.Scope, claims.Scopes)
	for _, required := range v.opts.RequiredScopes {
		if !granted[required] {
			return Principal{}, fmt.Errorf("%w: token lacks a required scope", ErrForbidden)
		}
	}
	for _, mapping := range v.opts.Mappings {
		if mapping.Issuer != claims.Issuer || mapping.Subject != claims.Subject {
			continue
		}
		return Principal{
			ID:      mapping.Principal,
			Issuer:  claims.Issuer,
			Subject: claims.Subject,
			Scopes:  sortedScopes(granted),
		}, nil
	}
	return Principal{}, fmt.Errorf("%w: no configured mapping for the verified identity", ErrForbidden)
}

// tokenHeader is the JOSE header subset this verifier understands.
type tokenHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ"`
	Critical  string `json:"crit"`
}

// tokenClaims is the JWT claim subset this verifier trusts. Numeric fields use
// numericDateClaim so a string or object can never be coerced into a date.
type tokenClaims struct {
	Issuer    string           `json:"iss"`
	Subject   string           `json:"sub"`
	Audience  json.RawMessage  `json:"aud"`
	Expires   numericDateClaim `json:"exp"`
	NotBefore numericDateClaim `json:"nbf"`
	Scope     string           `json:"scope"`
	Scopes    json.RawMessage  `json:"scp"`
}

// numericDateClaim accepts only a JSON number token. encoding/json would
// otherwise accept a quoted string into json.Number, silently treating it as a
// valid NumericDate.
type numericDateClaim string

func (c *numericDateClaim) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || trimmed[0] == '"' {
		return errors.New("oauth: numeric date must be a JSON number")
	}
	var number json.Number
	if err := json.Unmarshal(trimmed, &number); err != nil {
		return fmt.Errorf("oauth: numeric date must be a JSON number: %w", err)
	}
	*c = numericDateClaim(number)
	return nil
}

type algorithm struct {
	jose string
	size int
	ec   elliptic.Curve
}

func signingAlgorithm(name string) (algorithm, error) {
	switch name {
	case "RS256":
		return algorithm{jose: "RS256", size: sha256.Size}, nil
	case "RS384":
		return algorithm{jose: "RS384", size: sha512.Size384}, nil
	case "RS512":
		return algorithm{jose: "RS512", size: sha512.Size}, nil
	case "ES256":
		return algorithm{jose: "ES256", size: sha256.Size, ec: elliptic.P256()}, nil
	case "ES384":
		return algorithm{jose: "ES384", size: sha512.Size384, ec: elliptic.P384()}, nil
	case "ES512":
		return algorithm{jose: "ES512", size: sha512.Size, ec: elliptic.P521()}, nil
	default:
		return algorithm{}, fmt.Errorf("%w: unsupported signing algorithm %q", ErrInvalidToken, name)
	}
}

// verifySignature tries every candidate key with the algorithm declared by the
// token. A header algorithm must be compatible with the key type.
func verifySignature(keys []verificationKey, alg algorithm, signingInput, signature []byte) bool {
	var digest []byte
	switch alg.size {
	case sha256.Size:
		sum := sha256.Sum256(signingInput)
		digest = sum[:]
	case sha512.Size384:
		sum := sha512.Sum384(signingInput)
		digest = sum[:]
	case sha512.Size:
		sum := sha512.Sum512(signingInput)
		digest = sum[:]
	default:
		return false
	}
	for _, key := range keys {
		if key.alg != "" && key.alg != alg.jose {
			continue
		}
		switch {
		case key.rsa != nil && alg.ec == nil:
			var hash crypto.Hash
			switch alg.size {
			case sha256.Size:
				hash = crypto.SHA256
			case sha512.Size384:
				hash = crypto.SHA384
			default:
				hash = crypto.SHA512
			}
			if rsa.VerifyPKCS1v15(key.rsa, hash, digest, signature) == nil {
				return true
			}
		case key.ec != nil && alg.ec != nil:
			if key.ec.Curve != alg.ec {
				continue
			}
			// RFC 7518 section 3.4: signatures are the raw R || S
			// concatenation, each coordinate padded to the curve width.
			width := (key.ec.Curve.Params().BitSize + 7) / 8
			if len(signature) != 2*width {
				continue
			}
			r := new(big.Int).SetBytes(signature[:width])
			s := new(big.Int).SetBytes(signature[width:])
			if ecdsa.Verify(key.ec, digest, r, s) {
				return true
			}
		}
	}
	return false
}

// verificationKeys returns the currently trusted keys matching the token.
// Concurrent callers share exactly one JWKS fetch; failures are retried under a
// bounded exponential backoff while the last good keys stay trusted.
func (v *OAuthVerifier) verificationKeys(ctx context.Context, kid, alg string) ([]verificationKey, error) {
	for {
		v.mu.Lock()
		now := v.clock.Now()
		if len(v.keys) > 0 && now.Before(v.expiresAt) {
			matches := v.selectKeys(kid, alg)
			if len(matches) > 0 {
				v.mu.Unlock()
				return matches, nil
			}
			// An unknown key id triggers at most one refresh per gap.
			if now.Sub(v.refreshedAt) < minJWKSRefreshGap || v.backingOff(now) {
				v.mu.Unlock()
				return nil, fmt.Errorf("%w: no trusted signing key matches the token", ErrInvalidToken)
			}
		}
		if v.flight != nil {
			done := v.flight.done
			v.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if v.backingOff(now) {
			matches := v.selectKeys(kid, alg)
			v.mu.Unlock()
			if len(matches) > 0 {
				return matches, nil
			}
			return nil, fmt.Errorf("%w: no trusted signing key matches the token", ErrInvalidToken)
		}
		flight := &jwksFlight{done: make(chan struct{})}
		v.flight = flight
		v.mu.Unlock()

		keys, ttl, err := v.fetchJWKS(ctx)

		v.mu.Lock()
		now = v.clock.Now()
		if err == nil {
			v.keys = keys
			v.refreshedAt = now
			v.expiresAt = now.Add(ttl)
			v.lastFailureAt = time.Time{}
			v.failures = 0
		} else {
			v.failures++
			v.lastFailureAt = now
		}
		v.flight = nil
		close(flight.done)
		matches := v.selectKeys(kid, alg)
		v.mu.Unlock()

		if err == nil {
			if len(matches) == 0 {
				return nil, fmt.Errorf("%w: no trusted signing key matches the token", ErrInvalidToken)
			}
			return matches, nil
		}
		if len(matches) > 0 {
			return matches, nil
		}
		return nil, err
	}
}

// backingOff reports whether a failed fetch is still inside its retry window.
// The caller holds v.mu.
func (v *OAuthVerifier) backingOff(now time.Time) bool {
	if v.failures == 0 || v.lastFailureAt.IsZero() {
		return false
	}
	return now.Sub(v.lastFailureAt) < jwksBackoff(v.failures)
}

// jwksBackoff is a bounded exponential retry delay: 1s, 2s, 4s ... 30s.
func jwksBackoff(failures int) time.Duration {
	if failures < 1 {
		return 0
	}
	backoff := time.Second
	for i := 1; i < failures && backoff < maxJWKSBackoff; i++ {
		backoff *= 2
	}
	if backoff > maxJWKSBackoff {
		return maxJWKSBackoff
	}
	return backoff
}

func (v *OAuthVerifier) selectKeys(kid, alg string) []verificationKey {
	out := make([]verificationKey, 0, len(v.keys))
	for _, key := range v.keys {
		if alg != "" && key.alg != "" && key.alg != alg {
			continue
		}
		switch {
		case kid == "":
			if key.kid != "" {
				continue
			}
		case key.kid != kid:
			continue
		}
		out = append(out, key)
	}
	return out
}

// fetchJWKS fetches and parses the JWKS document without holding the verifier
// lock. Callers publish the result under the lock, so exactly one goroutine
// fetches within a flight.
func (v *OAuthVerifier) fetchJWKS(ctx context.Context) ([]verificationKey, time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.opts.JWKSURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("oauth: build jwks request: %w", err)
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	response, err := v.client.Do(request)
	if err != nil {
		return nil, 0, fmt.Errorf("oauth: fetch jwks: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("oauth: jwks endpoint returned status %d", response.StatusCode)
	}
	if response.ContentLength > v.opts.MaxJWKSBytes {
		return nil, 0, fmt.Errorf("oauth: jwks document exceeds max_jwks_bytes")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, v.opts.MaxJWKSBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("oauth: read jwks: %w", err)
	}
	if int64(len(body)) > v.opts.MaxJWKSBytes {
		return nil, 0, fmt.Errorf("oauth: jwks document exceeds max_jwks_bytes")
	}
	var document jwksDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return nil, 0, fmt.Errorf("oauth: jwks document is not JSON: %w", err)
	}
	if len(document.Keys) == 0 {
		return nil, 0, fmt.Errorf("oauth: jwks document contains no keys")
	}
	if len(document.Keys) > maxJWKSKeys {
		return nil, 0, fmt.Errorf("oauth: jwks document contains more than %d keys", maxJWKSKeys)
	}
	keys := make([]verificationKey, 0, len(document.Keys))
	for _, candidate := range document.Keys {
		key, ok := parseVerificationKey(candidate)
		if !ok {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, 0, fmt.Errorf("oauth: jwks document contains no usable verification key")
	}
	return keys, jwksTTL(response.Header.Get("Cache-Control")), nil
}

func jwksTTL(cacheControl string) time.Duration {
	for _, directive := range strings.Split(cacheControl, ",") {
		directive = strings.TrimSpace(directive)
		if !strings.HasPrefix(strings.ToLower(directive), "max-age=") {
			continue
		}
		seconds, err := strconv.ParseInt(strings.TrimSpace(directive[len("max-age="):]), 10, 64)
		if err != nil || seconds <= 0 {
			return defaultJWKSTTL
		}
		ttl := time.Duration(seconds) * time.Second
		if ttl < minJWKSTTL {
			return minJWKSTTL
		}
		if ttl > maxJWKSTTL {
			return maxJWKSTTL
		}
		return ttl
	}
	return defaultJWKSTTL
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	Alg    string   `json:"alg"`
	KeyOps []string `json:"key_ops"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

func parseVerificationKey(candidate jwk) (verificationKey, bool) {
	if candidate.Use != "" && candidate.Use != "sig" {
		return verificationKey{}, false
	}
	if len(candidate.KeyOps) > 0 && !containsString(candidate.KeyOps, "verify") {
		return verificationKey{}, false
	}
	if hasControlRunes(candidate.Kid) || len(candidate.Kid) > 256 {
		return verificationKey{}, false
	}
	switch candidate.Kty {
	case "RSA":
		modulusBytes, err := base64.RawURLEncoding.DecodeString(candidate.N)
		if err != nil {
			return verificationKey{}, false
		}
		exponentBytes, err := base64.RawURLEncoding.DecodeString(candidate.E)
		if err != nil || len(exponentBytes) == 0 || len(exponentBytes) > 4 {
			return verificationKey{}, false
		}
		modulus := new(big.Int).SetBytes(modulusBytes)
		if modulus.BitLen() < minRSAKeyBits {
			return verificationKey{}, false
		}
		exponent := 0
		for _, b := range exponentBytes {
			exponent = exponent<<8 | int(b)
		}
		if exponent < 3 || exponent%2 == 0 {
			return verificationKey{}, false
		}
		return verificationKey{
			kid: candidate.Kid,
			alg: candidate.Alg,
			rsa: &rsa.PublicKey{N: modulus, E: exponent},
		}, true
	case "EC":
		var curve elliptic.Curve
		var coordinateBytes int
		switch candidate.Crv {
		case "P-256":
			curve, coordinateBytes = elliptic.P256(), 32
		case "P-384":
			curve, coordinateBytes = elliptic.P384(), 48
		case "P-521":
			curve, coordinateBytes = elliptic.P521(), 66
		default:
			return verificationKey{}, false
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(candidate.X)
		if err != nil || len(xBytes) == 0 || len(xBytes) > coordinateBytes {
			return verificationKey{}, false
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(candidate.Y)
		if err != nil || len(yBytes) == 0 || len(yBytes) > coordinateBytes {
			return verificationKey{}, false
		}
		// SEC 1 uncompressed point: 0x04 || X || Y, each coordinate padded to
		// its curve size. ParseUncompressedPublicKey rejects off-curve points
		// and the point at infinity.
		point := make([]byte, 1+2*coordinateBytes)
		point[0] = 0x04
		copy(point[1+coordinateBytes-len(xBytes):1+coordinateBytes], xBytes)
		copy(point[1+2*coordinateBytes-len(yBytes):], yBytes)
		publicKey, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return verificationKey{}, false
		}
		return verificationKey{
			kid: candidate.Kid,
			alg: candidate.Alg,
			ec:  publicKey,
		}, true
	default:
		return verificationKey{}, false
	}
}

// numericDate parses a NumericDate claim in seconds. An empty value is
// reported as an error so expiry cannot be omitted.
func numericDate(raw numericDateClaim) (float64, error) {
	if raw == "" {
		return 0, errors.New("missing numeric date")
	}
	value, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || value <= 0 {
		return 0, errors.New("invalid numeric date")
	}
	return value, nil
}

func numericSeconds(now time.Time) float64 {
	return float64(now.UnixMilli()) / 1000
}

func audienceContains(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(string(raw))
	switch {
	case strings.HasPrefix(trimmed, `"`):
		var single string
		if json.Unmarshal(raw, &single) != nil {
			return false
		}
		return single == want
	case strings.HasPrefix(trimmed, `[`):
		var multiple []string
		if json.Unmarshal(raw, &multiple) != nil {
			return false
		}
		for _, entry := range multiple {
			if entry == want {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// scopeUnion merges the space-delimited scope claim and the scp claim (string
// or array) without accepting another type.
func scopeUnion(scope string, scp json.RawMessage) map[string]bool {
	out := map[string]bool{}
	for _, value := range strings.Fields(scope) {
		out[value] = true
	}
	if len(scp) == 0 {
		return out
	}
	trimmed := strings.TrimSpace(string(scp))
	switch {
	case strings.HasPrefix(trimmed, `"`):
		var single string
		if json.Unmarshal(scp, &single) == nil {
			for _, value := range strings.Fields(single) {
				out[value] = true
			}
		}
	case strings.HasPrefix(trimmed, `[`):
		var multiple []string
		if json.Unmarshal(scp, &multiple) == nil {
			for _, value := range multiple {
				for _, item := range strings.Fields(value) {
					out[item] = true
				}
			}
		}
	}
	return out
}

func sortedScopes(granted map[string]bool) []string {
	out := make([]string, 0, len(granted))
	for scope := range granted {
		out = append(out, scope)
	}
	sort.Strings(out)
	return out
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// secureIssuer validates a trusted issuer URL and removes one terminal slash,
// matching the configuration normal form.
func secureIssuer(name, value string) (string, error) {
	if err := validateSecureHTTPURL(name, value); err != nil {
		return "", err
	}
	return strings.TrimSuffix(value, "/"), nil
}

func validateSecureHTTPURL(name, value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return fmt.Errorf("oauth: %s must be an absolute http(s) URL without userinfo", name)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("oauth: %s must not contain a query or fragment", name)
	}
	if parsed.Scheme == "http" && !isLoopbackHostname(parsed.Hostname()) {
		return fmt.Errorf("oauth: %s plaintext http is allowed only for loopback hosts", name)
	}
	return nil
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if parsed, err := parseLiteralAddress(host); err == nil {
		return parsed.IsLoopback()
	}
	return false
}

func validPrincipalIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func hasControlRunes(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// systemClock is the default wall clock for a verifier constructed without one.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(duration time.Duration) contract.Timer {
	return systemTimer{timer: time.NewTimer(duration)}
}

// systemTimer adapts *time.Timer's channel field to the contract.Timer method.
type systemTimer struct {
	timer *time.Timer
}

func (t systemTimer) C() <-chan time.Time { return t.timer.C }

func (t systemTimer) Stop() bool { return t.timer.Stop() }
