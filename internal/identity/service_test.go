package identity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"golang.org/x/oauth2"
)

const testAudience = "https://registry.example.test/ci"

type keyMaterial struct {
	id  string
	key *rsa.PrivateKey
}

func makeKey(t *testing.T, id string) keyMaterial {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return keyMaterial{id, key}
}

func (key keyMaterial) fields() map[string]any {
	return map[string]any{"kty": "RSA", "kid": key.id, "use": "sig",
		"n": b64(key.key.N.Bytes()), "e": b64(big.NewInt(int64(key.key.E)).Bytes())}
}

func (key keyMaterial) sign(t *testing.T, algorithm string, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(map[string]string{"alg": algorithm, "kid": key.id})
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	body := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(body))
	var sig []byte
	if algorithm == "PS256" {
		sig, err = rsa.SignPSS(rand.Reader, key.key, crypto.SHA256, sum[:], nil)
	} else {
		sig, err = rsa.SignPKCS1v15(rand.Reader, key.key, crypto.SHA256, sum[:])
	}
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + b64(sig)
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

type fixture struct {
	server         *httptest.Server
	discovery      atomic.Int32
	keys           atomic.Int32
	token          atomic.Int32
	mu             sync.Mutex
	keyFields      []map[string]any
	metadataJWKs   string
	metadataIssuer string
	exchange       http.HandlerFunc
}

func newFixture(t *testing.T, fields ...map[string]any) *fixture {
	t.Helper()
	f := &fixture{keyFields: fields}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			f.discovery.Add(1)
			root, keys := f.server.URL, f.metadataJWKs
			if keys == "" {
				keys = root + "/jwks"
			}
			issuer := f.metadataIssuer
			if issuer == "" {
				issuer = root
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "jwks_uri": keys, "authorization_endpoint": root + "/authorize",
				"token_endpoint": root + "/token", "id_token_signing_alg_values_supported": []string{"RS256", "PS256"},
			})
		case "/jwks":
			f.keys.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": f.keyFields})
		case "/token":
			f.token.Add(1)
			if f.exchange == nil {
				http.Error(w, "provider token exchange disabled", http.StatusServiceUnavailable)
				return
			}
			f.exchange(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fixture) publish(fields ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keyFields = fields
}

func ghConfig(issuer string) Config {
	return Config{Workloads: []WorkloadConfig{{
		Kind: "github", Audience: testAudience, ProviderConfig: ProviderConfig{
			Issuer: issuer, MaxSessionSeconds: 240,
			Bindings: []Binding{{
				ID: "publish", Actor: "Module publisher", Roles: []access.Role{access.Publisher},
				Namespaces: []string{"networking"},
				Claims: map[string]string{
					"repository_id": "4928", "repository_owner_id": "401",
					"workflow_ref": "example/infra/.github/workflows/release.yml@refs/heads/main",
					"event_name":   "push", "ref": "refs/heads/main",
				},
			}},
		},
	}}}
}

func browserConfig(issuer string) BrowserConfig {
	return BrowserConfig{ClientID: "infra-console", ClientSecret: "owned-fixture-client-secret",
		RedirectURL: "https://registry.example.test/api/oidc/callback",
		ProviderConfig: ProviderConfig{Issuer: issuer, MaxSessionSeconds: 60, Bindings: []Binding{{
			ID: "review", Actor: "Release reviewer", Roles: []access.Role{access.Approver},
			Namespaces: []string{"networking"}, Claims: map[string]string{"sub": "reviewer-id", "tenant": "corp"},
		}}},
	}
}

func claims(issuer, audience string, now time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": "repo:example/infra:refs/heads/main", "aud": audience,
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(30 * time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"repository_id": "4928", "repository_owner_id": "401", "ref": "refs/heads/main", "event_name": "push",
		"workflow_ref": "example/infra/.github/workflows/release.yml@refs/heads/main",
	}
}

func newService(t *testing.T, f *fixture, c Config, now time.Time) *Service {
	t.Helper()
	s, err := New(t.Context(), c, f.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	return s
}

func TestWorkloadRequiresAudienceIdentityAndPolicy(t *testing.T) {
	key := makeKey(t, "before")
	f := newFixture(t, key.fields())
	now := time.Now().UTC().Truncate(time.Second)
	c := ghConfig(f.server.URL)
	s := newService(t, f, c, now)
	exact := claims(f.server.URL, testAudience, now)
	exact["roles"] = []string{"admin", "approver"}
	token := key.sign(t, "RS256", exact)
	p, err := s.Workload(t.Context(), token)
	if err != nil || !p.Can(access.Publisher, "networking") || p.Can(access.Publisher, "payments") ||
		p.Can(access.Admin, "networking") || p.Can(access.Approver, "networking") || p.ExpiresAt != now.Add(4*time.Minute) {
		t.Fatalf("approved workload has wrong scoped result: %v", err)
	}

	for _, test := range []struct {
		name  string
		claim string
		value any
	}{
		{"wrong issuer", "iss", "https://unconfigured.example.test"},
		{"wrong audience", "aud", "https://other.example.test"},
		{"multiple workload audiences", "aud", []string{testAudience, "other"}},
		{"wrong authorized party", "azp", "different"},
		{"wrong owner", "repository_owner_id", "13"},
		{"wrong repository", "repository_id", "71"},
		{"wrong workflow", "workflow_ref", "example/infra/.github/workflows/test.yml@refs/heads/main"},
		{"wrong ref", "ref", "refs/heads/experimental"},
		{"wrong event", "event_name", "pull_request_target"},
		{"expired", "exp", now.Unix()},
		{"not ready", "nbf", now.Add(time.Second).Unix()},
		{"future issue", "iat", now.Add(time.Second).Unix()},
		{"browser nonce", "nonce", "browser-bound"},
		{"no subject", "sub", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			modified := maps.Clone(exact)
			modified[test.claim] = test.value
			if _, err := s.Workload(t.Context(), key.sign(t, "RS256", modified)); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected refusal, got %v", err)
			}
		})
	}
	if _, err := s.Workload(t.Context(), key.sign(t, "PS256", exact)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("non-pinned signature algorithm accepted: %v", err)
	}
	if f.keys.Load() != 1 {
		t.Fatalf("unexpected key source fetches for reusable cached keys: %d", f.keys.Load())
	}

	latest := maps.Clone(exact)
	latest["exp"] = now.Add(time.Minute).Unix()
	result, err := s.Workload(t.Context(), key.sign(t, "RS256", latest))
	if err != nil || result.ExpiresAt != now.Add(time.Minute) {
		t.Fatalf("exchange outlived source token: %v", err)
	}
	if _, ok := s.Resolve(p.ID, now.Add(5*time.Minute)); ok {
		t.Fatal("local identity exceeded configured maximum")
	}
	if _, ok := s.Resolve(p.ID, now); ok {
		t.Fatal("expired local identity was restored")
	}
	// The same human-facing binding ID cannot expand previously minted scopes.
	policy := ghConfig(f.server.URL)
	policy.Workloads[0].Bindings[0].Namespaces = []string{"payments"}
	reloaded := newService(t, f, policy, now)
	if _, ok := reloaded.Resolve(p.ID, p.ExpiresAt); ok {
		t.Fatal("old token restored through a changed binding")
	}
}

func TestJWKSRotatesAndRetiredKeysExpire(t *testing.T) {
	old, fresh := makeKey(t, "old"), makeKey(t, "fresh")
	f := newFixture(t, old.fields())
	now := time.Now().UTC().Truncate(time.Second)
	s := newService(t, f, ghConfig(f.server.URL), now)
	claim := claims(f.server.URL, testAudience, now)
	oldToken := old.sign(t, "RS256", claim)
	if _, err := s.Workload(t.Context(), oldToken); err != nil {
		t.Fatal(err)
	}
	// Unknown kid refreshes the pinned issuer's keyset without restart.
	f.publish(fresh.fields())
	freshToken := fresh.sign(t, "RS256", claim)
	if _, err := s.Workload(t.Context(), freshToken); err != nil {
		t.Fatalf("rotated key rejected: %v", err)
	}
	if _, err := s.Workload(t.Context(), oldToken); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("discarded key still permits new exchange: %v", err)
	}

	// Remove the current key with no unknown-kid request to force refresh.
	f.publish(old.fields())
	now = now.Add(keyCacheLifetime + time.Second)
	s.now = func() time.Time { return now }
	if _, err := s.Workload(t.Context(), freshToken); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expired cached key still permits exchange: %v", err)
	}
	if _, err := s.Workload(t.Context(), oldToken); err != nil {
		t.Fatalf("current published key rejected: %v", err)
	}
}

func TestJWKSRejectsEncryptionUseAndMismatchedAlgorithm(t *testing.T) {
	key := makeKey(t, "fixture")
	now := time.Now().UTC().Truncate(time.Second)
	for _, test := range []struct {
		name  string
		alter func(map[string]any)
	}{
		{"encryption only", func(m map[string]any) { m["use"] = "enc" }},
		{"algorithm mismatch", func(m map[string]any) { m["alg"] = "PS256" }},
		{"operations without verify", func(m map[string]any) { m["key_ops"] = []string{"encrypt"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			fields := key.fields()
			test.alter(fields)
			f := newFixture(t, fields)
			s := newService(t, f, ghConfig(f.server.URL), now)
			if _, err := s.Workload(t.Context(), key.sign(t, "RS256", claims(f.server.URL, testAudience, now))); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("unapproved published key verified a token: %v", err)
			}
		})
	}
	f := newFixture(t, key.fields())
	c := ghConfig(f.server.URL)
	c.Workloads[0].Algorithms = []string{"PS256"}
	if _, err := newService(t, f, c, now).Workload(t.Context(), key.sign(t, "PS256", claims(f.server.URL, testAudience, now))); err != nil {
		t.Fatalf("approved algorithm rejected: %v", err)
	}
}

func TestGitLabScopedToProtectedJobIdentity(t *testing.T) {
	key := makeKey(t, "gitlab")
	f := newFixture(t, key.fields())
	now := time.Now().UTC().Truncate(time.Second)
	c := ghConfig(f.server.URL)
	w := &c.Workloads[0]
	w.Kind = "gitlab"
	w.Bindings[0].Claims = map[string]string{
		"job_project_id": "16", "job_namespace_id": "14", "ref_protected": "true", "ref_path": "refs/heads/main",
		"ci_config_ref_uri": "gitlab.example.test/mine/project//.gitlab-ci.yml@refs/heads/main", "pipeline_source": "push",
	}
	s := newService(t, f, c, now)
	exact := claims(f.server.URL, testAudience, now)
	for k, v := range w.Bindings[0].Claims {
		exact[k] = v
	}
	exact["job_project_id"], exact["ref_protected"] = 16, true
	if _, err := s.Workload(t.Context(), key.sign(t, "RS256", exact)); err != nil {
		t.Fatalf("protected job refused: %v", err)
	}
	exact["job_project_id"], exact["project_id"] = 123, 16
	if _, err := s.Workload(t.Context(), key.sign(t, "RS256", exact)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("fallback to untrusted project identity: %v", err)
	}
	exact["job_project_id"], exact["ref_protected"] = 16, false
	if _, err := s.Workload(t.Context(), key.sign(t, "RS256", exact)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("unprotected ref accepted: %v", err)
	}
}

func TestBrowserAuthorizationCodePKCEAndNonce(t *testing.T) {
	key := makeKey(t, "console")
	f := newFixture(t, key.fields())
	now := time.Now().UTC().Truncate(time.Second)
	c := browserConfig(f.server.URL)
	s := newService(t, f, Config{Browser: &c}, now)
	authURL, challenge, err := s.BrowserStart()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	query := u.Query()
	if u.Host != strings.TrimPrefix(f.server.URL, "https://") || u.Path != "/authorize" || query.Get("scope") != "openid" ||
		query.Get("client_id") != c.ClientID || query.Get("redirect_uri") != c.RedirectURL ||
		query.Get("nonce") != challenge.Nonce || query.Get("state") != challenge.State ||
		query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(challenge.Verifier) ||
		strings.Contains(authURL, challenge.Verifier) || strings.Contains(authURL, c.ClientSecret) {
		t.Fatal("authorization request lacks pinned browser flow")
	}
	_, distinct, err := s.BrowserStart()
	if err != nil || distinct.State == challenge.State || distinct.Nonce == challenge.Nonce || distinct.Verifier == challenge.Verifier {
		t.Fatal("independent browser starts share security material")
	}

	f.mu.Lock()
	f.exchange = func(w http.ResponseWriter, r *http.Request) {
		clientID, secret, ok := r.BasicAuth()
		if !ok || clientID != c.ClientID || secret != c.ClientSecret || r.Method != http.MethodPost ||
			r.FormValue("grant_type") != "authorization_code" || r.FormValue("redirect_uri") != c.RedirectURL ||
			r.FormValue("code_verifier") != challenge.Verifier {
			http.Error(w, "unexpected form", http.StatusBadRequest)
			return
		}
		payload := claims(f.server.URL, c.ClientID, now)
		payload["sub"], payload["tenant"], payload["nonce"] = "reviewer-id", "corp", challenge.Nonce
		switch r.FormValue("code") {
		case "valid-code":
		case "wrong-nonce":
			payload["nonce"] = "unrelated challenge"
		case "wrong-tenant":
			payload["tenant"] = "other"
		case "wrong-audience":
			payload["aud"] = "different-client"
		case "wrong-party":
			payload["aud"], payload["azp"] = []string{c.ClientID, "another-client"}, "another-client"
		case "missing-party":
			payload["aud"] = []string{c.ClientID, "another-client"}
		case "valid-party":
			payload["aud"], payload["azp"] = []string{c.ClientID, "another-client"}, c.ClientID
		case "signed-token-hash":
			sum := sha256.Sum256([]byte("fixture-oauth-access"))
			payload["at_hash"] = b64(sum[:16])
		case "wrong-token-hash":
			sum := sha256.Sum256([]byte("unrelated-oauth-access"))
			payload["at_hash"] = b64(sum[:16])
		default:
			http.Error(w, "unknown code", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fixture-oauth-access", "token_type": "Bearer", "id_token": key.sign(t, "RS256", payload),
		})
	}
	f.mu.Unlock()
	if _, err := s.BrowserFinish(t.Context(), "valid-code", "wrong state", challenge); !errors.Is(err, ErrAuthentication) || f.token.Load() != 0 {
		t.Fatalf("callback with unrelated state reached token provider: %v", err)
	}
	expired := challenge
	expired.ExpiresAt = now
	if _, err := s.BrowserFinish(t.Context(), "valid-code", challenge.State, expired); !errors.Is(err, ErrAuthentication) || f.token.Load() != 0 {
		t.Fatalf("expired browser challenge reached token provider: %v", err)
	}
	for _, code := range []string{"wrong-nonce", "wrong-tenant", "wrong-audience", "wrong-party", "missing-party", "wrong-token-hash"} {
		if _, err := s.BrowserFinish(t.Context(), code, challenge.State, challenge); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("invalid browser case %s was allowed: %v", code, err)
		}
	}
	for _, code := range []string{"valid-code", "valid-party", "signed-token-hash"} {
		p, err := s.BrowserFinish(t.Context(), code, challenge.State, challenge)
		if err != nil || !p.Can(access.Approver, "networking") || p.Can(access.Approver, "private") ||
			p.Can(access.Publisher, "networking") || p.ExpiresAt != now.Add(time.Minute) {
			t.Fatalf("browser callback failed for configured identity: %v", err)
		}
	}
}

func TestConfigFailsClosedBeforeDiscovery(t *testing.T) {
	f := newFixture(t)
	for _, change := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"workload admin", func(c *Config) { c.Workloads[0].Bindings[0].Roles = []access.Role{access.Admin} }},
		{"workload approval", func(c *Config) { c.Workloads[0].Bindings[0].Roles = []access.Role{access.Approver} }},
		{"unsafe publisher event", func(c *Config) { c.Workloads[0].Bindings[0].Claims["event_name"] = "pull_request_target" }},
		{"overlapping authorities", func(c *Config) {
			provider := &c.Workloads[0]
			change := provider.Bindings[0]
			change.ID = "other-publisher"
			provider.Bindings = append(provider.Bindings, change)
		}},
		{"unpinned workflow", func(c *Config) { delete(c.Workloads[0].Bindings[0].Claims, "workflow_ref") }},
		{"shared human audience", func(c *Config) {
			browser := browserConfig(c.Workloads[0].Issuer)
			browser.ClientID = c.Workloads[0].Audience
			c.Browser = &browser
		}},
		{"unsupported symmetric algorithm", func(c *Config) { c.Workloads[0].Algorithms = []string{"HS256"} }},
	} {
		t.Run(change.name, func(t *testing.T) {
			c := ghConfig(f.server.URL)
			change.mutate(&c)
			if _, err := New(t.Context(), c, f.server.Client()); !errors.Is(err, ErrConfiguration) {
				t.Fatalf("invalid policy loaded: %v", err)
			}
		})
	}
	if f.discovery.Load() != 0 {
		t.Fatal("invalid configuration reached the provider")
	}
	f.mu.Lock()
	f.metadataJWKs = "https://unconfigured.example.test/jwks"
	f.mu.Unlock()
	if _, err := New(t.Context(), ghConfig(f.server.URL), f.server.Client()); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("unconfigured signing key origin loaded: %v", err)
	}
	if f.keys.Load() != 0 {
		t.Fatal("unapproved profiles attempted key retrieval")
	}
}

func TestIssuerWithTrailingSlashIsMatchedExactly(t *testing.T) {
	key := makeKey(t, "fixture")
	f := newFixture(t, key.fields())
	issuer := f.server.URL + "/"
	f.mu.Lock()
	f.metadataIssuer = issuer
	f.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	s := newService(t, f, ghConfig(issuer), now)
	if _, err := s.Workload(t.Context(), key.sign(t, "RS256", claims(issuer, testAudience, now))); err != nil {
		t.Fatalf("authorized issuer refused: %v", err)
	}
	if _, err := s.Workload(t.Context(), key.sign(t, "RS256", claims(f.server.URL, testAudience, now))); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("issuer alias accepted: %v", err)
	}
}
