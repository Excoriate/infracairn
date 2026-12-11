package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const maxTokenBytes = 24 * 1024

type Service struct {
	workloads map[string]*source
	browser   *source
	oauth     oauth2.Config
	grants    map[string]binding
	now       func() time.Time
}

type source struct {
	policy
	verifiers map[string]*oidc.IDTokenVerifier
	client    *http.Client
}

// New validates policies before discovering their exact HTTPS issuers. client
// may supply organizational TLS roots; redirects and unlisted origins remain
// disabled. Keep the returned service for its lifetime to retain JWKS caches.
func New(ctx context.Context, cfg Config, client *http.Client) (*Service, error) {
	if len(cfg.Workloads) > 24 {
		return nil, fmt.Errorf("%w: too many issuers", ErrConfiguration)
	}
	s := &Service{workloads: map[string]*source{}, grants: map[string]binding{}, now: time.Now}
	policies := make([]policy, 0, len(cfg.Workloads))
	issuers := map[string]string{}
	for _, c := range cfg.Workloads {
		if !slices.Contains([]string{"github", "gitlab", "generic"}, c.Kind) || (c.Issuer == githubIssuer && c.Kind != "github") {
			return nil, fmt.Errorf("%w: workload issuer kind", ErrConfiguration)
		}
		p, err := makePolicy(c.ProviderConfig, "workload", c.Kind, c.Audience)
		if err != nil {
			return nil, err
		}
		if _, ok := issuers[p.issuer]; ok {
			return nil, fmt.Errorf("%w: duplicate workload issuer", ErrConfiguration)
		}
		issuers[p.issuer] = p.audience
		policies = append(policies, p)
	}

	var browser policy
	var browserAuth oauth2.AuthStyle
	if c := cfg.Browser; c != nil {
		var err error
		browser, err = makePolicy(c.ProviderConfig, "browser", "browser", c.ClientID)
		if err != nil {
			return nil, err
		}
		if issuers[c.Issuer] == c.ClientID {
			return nil, fmt.Errorf("%w: browser client and workload audience must differ", ErrConfiguration)
		}
		callback, err := endpoint(c.RedirectURL)
		if err != nil || callback.Path == "" || callback.RawQuery != "" {
			return nil, fmt.Errorf("%w: browser callback must be an exact HTTPS URL", ErrConfiguration)
		}
		switch c.AuthStyle {
		case "", "client_secret_basic":
			browserAuth = oauth2.AuthStyleInHeader
		case "client_secret_post", "none":
			browserAuth = oauth2.AuthStyleInParams
		default:
			return nil, fmt.Errorf("%w: browser client authentication style", ErrConfiguration)
		}
		if c.AuthStyle == "none" && c.ClientSecret != "" ||
			c.AuthStyle != "none" && !opaqueText(c.ClientSecret, 4096) {
			return nil, fmt.Errorf("%w: browser client secret does not match the authentication style", ErrConfiguration)
		}
	}

	clock := func() time.Time { return s.now() }
	for _, p := range policies {
		src, _, err := discover(ctx, p, client, clock)
		if err != nil {
			return nil, err
		}
		s.workloads[p.issuer] = src
		for _, b := range p.bindings {
			s.grants[b.grant.ID] = b
		}
	}
	if c := cfg.Browser; c != nil {
		src, provider, err := discover(ctx, browser, client, clock)
		if err != nil {
			return nil, err
		}
		ep := provider.Endpoint()
		if !permitted(ep.AuthURL, browser.origins) || !permitted(ep.TokenURL, browser.origins) {
			return nil, fmt.Errorf("%w: browser provider endpoints must use an allowed HTTPS origin", ErrConfiguration)
		}
		ep.AuthStyle = browserAuth
		s.browser = src
		s.oauth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.RedirectURL,
			Endpoint: ep, Scopes: []string{oidc.ScopeOpenID}}
		for _, b := range browser.bindings {
			s.grants[b.grant.ID] = b
		}
	}
	return s, nil
}

func discover(ctx context.Context, p policy, base *http.Client, now func() time.Time) (*source, *oidc.Provider, error) {
	client := boundedClient(base, p.origins)
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), p.issuer)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	var info struct {
		Issuer  string `json:"issuer"`
		JWKSURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&info); err != nil || info.Issuer != p.issuer || !permitted(info.JWKSURL, p.origins) {
		return nil, nil, fmt.Errorf("%w: issuer metadata or key origin", ErrConfiguration)
	}
	verifiers := make(map[string]*oidc.IDTokenVerifier, len(p.algorithms))
	for _, alg := range p.algorithms {
		keyClient := *client
		keyClient.Transport = signingKeyTransport{base: client.Transport, algorithm: alg}
		keys := &refreshingKeys{client: &keyClient, url: info.JWKSURL, now: now}
		verifiers[alg] = oidc.NewVerifier(p.issuer, keys, &oidc.Config{
			ClientID: p.audience, SupportedSigningAlgs: []string{alg}, Now: now,
		})
	}
	return &source{policy: p, verifiers: verifiers, client: client}, provider, nil
}

// Workload verifies an issuer-signed CI ID token. The untrusted issuer field
// selects a preconfigured verifier without directing any network request.
func (s *Service) Workload(ctx context.Context, token string) (access.Principal, error) {
	if len(s.workloads) == 0 {
		return access.Principal{}, ErrDisabled
	}
	untrusted, ok := tokenClaims(token)
	if !ok {
		return access.Principal{}, ErrAuthentication
	}
	issuer, ok := getString(untrusted, "iss")
	src := s.workloads[issuer]
	if !ok || src == nil {
		return access.Principal{}, ErrAuthentication
	}
	return src.authenticate(ctx, token, "", "", s.now())
}

// Resolve re-applies current binding scopes for a previously authenticated
// identity, after the caller validates its own sealed session or access token.
func (s *Service) Resolve(id string, expires time.Time) (access.Principal, bool) {
	b, ok := s.grants[id]
	now := s.now()
	if !ok || !expires.After(now) || expires.After(now.Add(b.ttl)) {
		return access.Principal{}, false
	}
	return b.principal(expires), true
}

func (s *source) authenticate(ctx context.Context, raw, nonce, accessToken string, now time.Time) (access.Principal, error) {
	alg, ok := tokenAlgorithm(raw)
	verifier := s.verifiers[alg]
	if !ok || verifier == nil {
		return access.Principal{}, ErrAuthentication
	}
	t, err := verifier.Verify(ctx, raw)
	if err != nil || t.Issuer != s.issuer || !opaqueText(t.Subject, 1024) ||
		t.IssuedAt.IsZero() || t.IssuedAt.After(now) || !t.Expiry.After(now) ||
		!t.Expiry.After(t.IssuedAt) {
		return access.Principal{}, ErrAuthentication
	}
	var rawClaims json.RawMessage
	if err := t.Claims(&rawClaims); err != nil {
		return access.Principal{}, ErrAuthentication
	}
	claims, ok := object(string(rawClaims))
	if !ok {
		return access.Principal{}, ErrAuthentication
	}
	if notBefore, exists := claims["nbf"]; exists {
		n, ok := notBefore.(json.Number)
		if !ok {
			return access.Principal{}, ErrAuthentication
		}
		value, err := n.Int64()
		if err != nil || value < 0 || value > now.Unix() {
			return access.Principal{}, ErrAuthentication
		}
	}
	if s.mode == "workload" && len(t.Audience) != 1 {
		return access.Principal{}, ErrAuthentication
	}
	if authorizedParty, exists := claims["azp"]; exists || len(t.Audience) > 1 {
		if authorizedParty != s.audience {
			return access.Principal{}, ErrAuthentication
		}
	}
	if s.mode == "browser" {
		if !sameSecret(t.Nonce, nonce) || t.AccessTokenHash != "" && t.VerifyAccessToken(accessToken) != nil {
			return access.Principal{}, ErrAuthentication
		}
	}
	if s.mode == "workload" && t.Nonce != "" {
		return access.Principal{}, ErrAuthentication
	}
	var selected *binding
	for i := range s.bindings {
		candidate := &s.bindings[i]
		if !matches(candidate.claims, claims) {
			continue
		}
		if selected != nil {
			return access.Principal{}, ErrAuthentication
		}
		selected = candidate
	}
	if selected == nil {
		return access.Principal{}, ErrAuthentication
	}
	expires := now.Add(selected.ttl)
	if t.Expiry.Before(expires) {
		expires = t.Expiry.UTC()
	}
	return selected.principal(expires), nil
}

func (b binding) principal(expires time.Time) access.Principal {
	p := b.grant
	p.Roles, p.Namespaces, p.Preview, p.Profiles = slices.Clone(p.Roles), slices.Clone(p.Namespaces), slices.Clone(p.Preview), slices.Clone(p.Profiles)
	p.ExpiresAt = expires
	return p
}

func tokenAlgorithm(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return "", false
	}
	header, _, ok := strings.Cut(raw, ".")
	if !ok || len(header) > 2048 {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return "", false
	}
	fields, ok := object(string(decoded))
	if !ok {
		return "", false
	}
	algorithm, ok := getString(fields, "alg")
	if keyID, exists := getString(fields, "kid"); !exists || !opaqueText(keyID, 256) {
		return "", false
	}
	return algorithm, ok
}

func tokenClaims(raw string) (map[string]any, bool) {
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return nil, false
	}
	_, remainder, ok := strings.Cut(raw, ".")
	payload, signature, separated := strings.Cut(remainder, ".")
	if !ok || !separated || payload == "" || signature == "" || strings.Contains(signature, ".") {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	return object(string(decoded))
}

func object(raw string) (map[string]any, bool) {
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	open, err := d.Token()
	if err != nil || open != json.Delim('{') {
		return nil, false
	}
	fields := map[string]any{}
	for d.More() {
		key, keyErr := d.Token()
		name, ok := key.(string)
		if keyErr != nil || !ok {
			return nil, false
		}
		if _, exists := fields[name]; exists {
			return nil, false
		}
		var value any
		if err := d.Decode(&value); err != nil {
			return nil, false
		}
		fields[name] = value
	}
	closeToken, err := d.Token()
	if err != nil || closeToken != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	return fields, err == io.EOF
}

func getString(claims map[string]any, key string) (string, bool) {
	s, ok := claims[key].(string)
	return s, ok
}

func matches(expected map[string]string, claims map[string]any) bool {
	for key, value := range expected {
		// Project identifiers and protected flags use either JSON string or
		// scalar encodings on supported CI issuers. Arrays and null never match.
		switch stated := claims[key].(type) {
		case string:
			if stated != value {
				return false
			}
		case bool:
			if strconv.FormatBool(stated) != value {
				return false
			}
		case json.Number:
			if stated.String() != value {
				return false
			}
		default:
			return false
		}
	}
	return true
}
