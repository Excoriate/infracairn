package httpapi

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/identity"
)

const (
	testOIDCOrigin   = "https://registry.example.test"
	testOIDCCallback = "/auth/oidc/callback"
	testOIDCAudience = "infracairn-ci"
	testOIDCClient   = "infracairn-web"
	testOIDCSecret   = "disposable-fixture-client-secret"
	testOIDCWorkflow = "example/infra/.github/workflows/release.yml@refs/heads/main"
)

type oidcAuthorizationCode struct {
	challenge string
	idToken   string
}

type oidcProviderFixture struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	exchanges atomic.Int32
	mu        sync.Mutex
	codes     map[string]oidcAuthorizationCode
}

func newOIDCProviderFixture(t *testing.T) *oidcProviderFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcProviderFixture{key: key, codes: make(map[string]oidcAuthorizationCode)}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *oidcProviderFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.server.URL, "jwks_uri": f.server.URL + "/jwks",
			"authorization_endpoint": f.server.URL + "/authorize", "token_endpoint": f.server.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/jwks":
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "oidc-test-key", "use": "sig", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes()),
		}}})
	case "/token":
		f.exchanges.Add(1)
		client, secret, ok := r.BasicAuth()
		if !ok || client != testOIDCClient || secret != testOIDCSecret || r.Method != http.MethodPost ||
			r.FormValue("grant_type") != "authorization_code" || r.FormValue("redirect_uri") != testOIDCOrigin+testOIDCCallback {
			http.Error(w, "unexpected token request", http.StatusBadRequest)
			return
		}
		code := r.FormValue("code")
		f.mu.Lock()
		response, exists := f.codes[code]
		delete(f.codes, code)
		f.mu.Unlock()
		verifier := r.FormValue("code_verifier")
		challenge := sha256.Sum256([]byte(verifier))
		if !exists || verifier == "" || base64.RawURLEncoding.EncodeToString(challenge[:]) != response.challenge {
			http.Error(w, "invalid authorization code or PKCE verifier", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token": response.idToken, "access_token": "fixture-oauth-access", "token_type": "Bearer",
		})
	default:
		http.NotFound(w, r)
	}
}

func (f *oidcProviderFixture) signed(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload := encodeOIDCTestJSON(t, claims)
	header := []byte(`{"alg":"RS256","kid":"oidc-test-key"}`)
	body := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(body))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *oidcProviderFixture) config() identity.Config {
	return identity.Config{
		Workloads: []identity.WorkloadConfig{{
			Kind: "github", Audience: testOIDCAudience, ProviderConfig: identity.ProviderConfig{
				Issuer: f.server.URL, MaxSessionSeconds: 240,
				Bindings: []identity.Binding{{
					ID: "publish", Actor: "Module publisher", Roles: []access.Role{access.Publisher},
					Namespaces: []string{"networking"},
					Claims: map[string]string{
						"repository_id": "4928", "repository_owner_id": "401", "workflow_ref": testOIDCWorkflow,
						"event_name": "push", "ref": "refs/heads/main",
					},
				}},
			},
		}},
		Browser: &identity.BrowserConfig{
			ClientID: testOIDCClient, ClientSecret: testOIDCSecret, RedirectURL: testOIDCOrigin + testOIDCCallback,
			ProviderConfig: identity.ProviderConfig{
				Issuer: f.server.URL, MaxSessionSeconds: 240,
				Bindings: []identity.Binding{{
					ID: "review", Actor: "Release reviewer", Roles: []access.Role{access.Approver},
					Namespaces: []string{"networking"}, Claims: map[string]string{"sub": "reviewer-id", "tenant": "corp"},
				}},
			},
		},
	}
}

func (f *oidcProviderFixture) service(t *testing.T, config identity.Config) *identity.Service {
	t.Helper()
	svc, err := identity.New(t.Context(), config, f.server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func encodeOIDCTestJSON(t *testing.T, body any) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func oidcApplicationConfig(t *testing.T, f *oidcProviderFixture) Config {
	t.Helper()
	dir := t.TempDir()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, name := range []string{"networking", "other"} {
		if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: name}, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	store, err := blob.OpenStore(t.Context(), blob.Config{Directory: filepath.Join(dir, "blobs")})
	if err != nil {
		t.Fatal(err)
	}
	dirAuth, err := access.NewDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(key[:])
	if err != nil {
		t.Fatal(err)
	}
	return Config{DB: db, Blobs: store, Auth: dirAuth, Seal: seal, BaseURL: testOIDCOrigin,
		BrowserOIDC: true, Identity: f.service(t, f.config())}
}

func oidcApplication(t *testing.T, config Config) *server {
	t.Helper()
	app, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return app.(*server)
}

func oidcRequest(t *testing.T, app *server, method, path, bearer string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		raw = encodeOIDCTestJSON(t, body)
	}
	req := httptest.NewRequestWithContext(t.Context(), method, app.base.String()+path, bytes.NewReader(raw))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.ServeHTTP(response, req)
	return response
}

func requireOIDCStatus(t *testing.T, response *httptest.ResponseRecorder, status int) {
	t.Helper()
	if response.Code != status || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP status = %d, want %d with no-store", response.Code, status)
	}
}

func oidcResponseJSON[T any](t *testing.T, response *httptest.ResponseRecorder) T {
	t.Helper()
	var payload T
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func oidcCookie(response *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func requireOIDCActor(t *testing.T, app *server, bearer string, cookie *http.Cookie, wantActor string, wantRole access.Role) {
	t.Helper()
	response := oidcRequest(t, app, http.MethodGet, "/api/v1/whoami", bearer, nil, cookie)
	requireOIDCStatus(t, response, http.StatusOK)
	payload := oidcResponseJSON[struct {
		Actor      string
		Roles      []access.Role
		Namespaces []string
		OIDC       bool
	}](t, response)
	var roles []access.Role
	var namespaces []string
	if wantRole != "" {
		roles = []access.Role{wantRole}
		namespaces = []string{"networking"}
	}
	if payload.Actor != wantActor || !payload.OIDC || !slices.Equal(payload.Roles, roles) || !slices.Equal(payload.Namespaces, namespaces) {
		t.Fatal("whoami did not reflect the expected registry actor, role and namespace")
	}
}

func TestOIDCWorkloadExchange(t *testing.T) {
	provider := newOIDCProviderFixture(t)
	config := oidcApplicationConfig(t, provider)
	app := oidcApplication(t, config)
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(90 * time.Second)
	claims := map[string]any{
		"iss": provider.server.URL, "aud": testOIDCAudience, "sub": "repo:example/infra:refs/heads/main",
		"iat": now.Add(-time.Minute).Unix(), "exp": expiry.Unix(), "nbf": now.Add(-time.Minute).Unix(),
		"repository_id": "4928", "repository_owner_id": "401", "workflow_ref": testOIDCWorkflow,
		"event_name": "push", "ref": "refs/heads/main", "roles": []string{"admin", "approver"},
	}
	exchange := func(t *testing.T, subject string) *httptest.ResponseRecorder {
		t.Helper()
		return oidcRequest(t, app, http.MethodPost, "/api/v1/auth/workload", "", map[string]string{"subject_token": subject}, nil)
	}
	for _, test := range []struct {
		name, claim string
		value       any
	}{
		{"wrong audience", "aud", "different-service"},
		{"wrong workflow", "workflow_ref", "example/infra/.github/workflows/other.yml@refs/heads/main"},
		{"expired issuer token", "exp", now.Add(-time.Second).Unix()},
	} {
		t.Run(test.name, func(t *testing.T) {
			original := claims[test.claim]
			claims[test.claim] = test.value
			defer func() { claims[test.claim] = original }()
			subject := provider.signed(t, claims)
			response := exchange(t, subject)
			requireOIDCStatus(t, response, http.StatusUnauthorized)
			payload := oidcResponseJSON[problem](t, response)
			if payload.Code != "workload_identity_refused" || strings.Contains(response.Body.String(), subject) {
				t.Fatal("workload denial did not produce the expected public error")
			}
		})
	}

	subject := provider.signed(t, claims)
	response := exchange(t, subject)
	requireOIDCStatus(t, response, http.StatusOK)
	payload := oidcResponseJSON[struct {
		Token     string    `json:"access_token"`
		Type      string    `json:"token_type"`
		ExpiresAt time.Time `json:"expires_at"`
	}](t, response)
	if payload.Token == "" || payload.Token == subject || payload.Type != "Bearer" || !payload.ExpiresAt.Equal(expiry) ||
		len(response.Result().Cookies()) != 0 {
		t.Fatal("exchange did not issue a distinct bearer bounded by the signed token expiry")
	}
	requireOIDCActor(t, app, payload.Token, nil, "Module publisher", access.Publisher)
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodGet, "/api/v1/whoami", subject, nil, nil), http.StatusUnauthorized)
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodGet, "/api/v1/namespaces/networking/audit", payload.Token, nil, nil), http.StatusNotFound)
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodPut, "/api/v1/namespaces/networking", payload.Token, map[string]bool{"public": true}, nil), http.StatusNotFound)

	otherConfig := config
	otherConfig.BaseURL = "https://other-registry.example.test"
	otherApp := oidcApplication(t, otherConfig)
	requireOIDCStatus(t, oidcRequest(t, otherApp, http.MethodGet, "/api/v1/whoami", payload.Token, nil, nil), http.StatusUnauthorized)

	changedBindings := provider.config()
	changedBindings.Workloads[0].Bindings[0].Namespaces = []string{"other"}
	changedConfig := config
	changedConfig.Identity = provider.service(t, changedBindings)
	changedApp := oidcApplication(t, changedConfig)
	requireOIDCStatus(t, oidcRequest(t, changedApp, http.MethodGet, "/api/v1/whoami", payload.Token, nil, nil), http.StatusUnauthorized)

	t.Run("large signed token", func(t *testing.T) {
		claims["fixture_metadata"] = strings.Repeat("x", 16<<10)
		padded := provider.signed(t, claims)
		if len(padded) <= 20<<10 || len(padded) > 24<<10 {
			t.Fatal("fixture JWT is outside the expected size range")
		}
		requireOIDCStatus(t, exchange(t, padded), http.StatusOK)
	})

	app.now = func() time.Time { return expiry }
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodGet, "/api/v1/whoami", payload.Token, nil, nil), http.StatusUnauthorized)
}

func TestOIDCBrowserSession(t *testing.T) {
	provider := newOIDCProviderFixture(t)
	config := oidcApplicationConfig(t, provider)
	app := oidcApplication(t, config)
	start := func(t *testing.T) (url.Values, *http.Cookie) {
		t.Helper()
		response := oidcRequest(t, app, http.MethodGet, "/auth/oidc/start", "", nil, nil)
		requireOIDCStatus(t, response, http.StatusSeeOther)
		location, err := url.Parse(response.Header().Get("Location"))
		if err != nil || location.Scheme+"://"+location.Host != provider.server.URL || location.Path != "/authorize" {
			t.Fatal("browser start did not redirect to the discovered authorization endpoint")
		}
		query := location.Query()
		if query.Get("response_type") != "code" || query.Get("client_id") != testOIDCClient || query.Get("scope") != "openid" ||
			query.Get("redirect_uri") != testOIDCOrigin+testOIDCCallback || query.Get("nonce") == "" || query.Get("state") == "" ||
			query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" ||
			query.Has("code_verifier") || query.Has("client_secret") {
			t.Fatal("authorization redirect did not carry the configured OIDC/PKCE parameters")
		}
		challenge := oidcCookie(response, "infracairn_oidc_challenge")
		if challenge == nil || !challenge.HttpOnly || !challenge.Secure || challenge.SameSite != http.SameSiteLaxMode ||
			challenge.Path != testOIDCCallback || challenge.Value == "" || challenge.MaxAge <= 0 || challenge.Domain != "" {
			t.Fatal("browser start did not set a short-lived, callback-scoped challenge cookie")
		}
		return query, challenge
	}
	callback := func(t *testing.T, app *server, code, state string, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		query := url.Values{"code": {code}, "state": {state}}
		response := oidcRequest(t, app, http.MethodGet, testOIDCCallback+"?"+query.Encode(), "", nil, cookie)
		requireOIDCStatus(t, response, status)
		cleared := oidcCookie(response, "infracairn_oidc_challenge")
		if cleared == nil || cleared.Value != "" || cleared.MaxAge >= 0 || cleared.Path != testOIDCCallback {
			t.Fatal("callback did not clear the challenge on its original path")
		}
		if status != http.StatusSeeOther && oidcCookie(response, "infracairn_session") != nil {
			t.Fatal("refused callback issued a session")
		}
		return response
	}
	putCode := func(t *testing.T, code, challenge, nonce string) time.Time {
		t.Helper()
		now := time.Now().UTC().Truncate(time.Second)
		expiry := now.Add(90 * time.Second)
		token := provider.signed(t, map[string]any{
			"iss": provider.server.URL, "sub": "reviewer-id", "aud": testOIDCClient,
			"tenant": "corp", "nonce": nonce, "iat": now.Add(-time.Minute).Unix(), "exp": expiry.Unix(),
		})
		provider.mu.Lock()
		provider.codes[code] = oidcAuthorizationCode{challenge, token}
		provider.mu.Unlock()
		return expiry
	}

	query, challenge := start(t)
	callback(t, app, "unused", query.Get("state"), nil, http.StatusUnauthorized)
	callback(t, app, "unused", "wrong-state", challenge, http.StatusUnauthorized)
	otherConfig := config
	otherConfig.BaseURL = "https://other-registry.example.test"
	otherApp := oidcApplication(t, otherConfig)
	callback(t, otherApp, "unused", query.Get("state"), challenge, http.StatusUnauthorized)
	if n := provider.exchanges.Load(); n != 0 {
		t.Fatalf("invalid challenge or state reached the token endpoint %d times", n)
	}

	query, challenge = start(t)
	putCode(t, "wrong-verifier", "unrelated-provider-challenge", query.Get("nonce"))
	callback(t, app, "wrong-verifier", query.Get("state"), challenge, http.StatusUnauthorized)

	query, challenge = start(t)
	putCode(t, "wrong-nonce", query.Get("code_challenge"), "unrelated-nonce")
	callback(t, app, "wrong-nonce", query.Get("state"), challenge, http.StatusUnauthorized)
	if n := provider.exchanges.Load(); n != 2 {
		t.Fatalf("PKCE and nonce refusals made %d token requests, want 2", n)
	}

	query, challenge = start(t)
	expiry := putCode(t, "valid-code", query.Get("code_challenge"), query.Get("nonce"))
	response := callback(t, app, "valid-code", query.Get("state"), challenge, http.StatusSeeOther)
	session := oidcCookie(response, "infracairn_session")
	if session == nil || !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode ||
		session.Path != "/" || session.Domain != "" || session.Value == "" || !session.Expires.Equal(expiry) ||
		response.Header().Get("Location") != "/" {
		t.Fatal("successful callback did not redirect with the expected host-only session cookie")
	}
	callback(t, app, "valid-code", query.Get("state"), challenge, http.StatusUnauthorized)
	requireOIDCActor(t, app, "", session, "Release reviewer", access.Approver)
	requireOIDCActor(t, otherApp, "", session, "", "")
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodGet, "/api/v1/namespaces/networking/audit", "", nil, session), http.StatusOK)
	requireOIDCStatus(t, oidcRequest(t, app, http.MethodGet, "/api/v1/namespaces/other/audit", "", nil, session), http.StatusNotFound)

	app.now = func() time.Time { return expiry }
	requireOIDCActor(t, app, "", session, "", "")
}
