package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
)

var (
	ErrDisabled       = errors.New("identity method disabled")
	ErrAuthentication = errors.New("identity credential refused")
	ErrUnavailable    = errors.New("identity provider unavailable")
	ErrConfiguration  = errors.New("invalid identity configuration")

	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	claimPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$`)
	digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	numberPattern = regexp.MustCompile(`^[1-9][0-9]{0,20}$`)
)

const githubIssuer = "https://token.actions.githubusercontent.com"

// Config is supplied only by the operator. An empty value leaves both forms of
// federation disabled without contacting any provider.
type Config struct {
	Workloads []WorkloadConfig `json:"workloads,omitempty"`
	Browser   *BrowserConfig   `json:"browser,omitempty"`
}

type ProviderConfig struct {
	Issuer            string    `json:"issuer"`
	Algorithms        []string  `json:"algorithms,omitempty"`
	AllowedOrigins    []string  `json:"allowed_origins,omitempty"`
	MaxSessionSeconds int       `json:"max_session_seconds,omitempty"`
	Bindings          []Binding `json:"bindings"`
}

type WorkloadConfig struct {
	ProviderConfig
	Kind     string `json:"kind"` // github, gitlab, or generic
	Audience string `json:"audience"`
}

type BrowserConfig struct {
	ProviderConfig
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	RedirectURL  string `json:"redirect_url"`
	AuthStyle    string `json:"auth_style,omitempty"` // client_secret_basic, client_secret_post, or none
}

// Binding matches all configured claims exactly. Authority comes only from the
// operator-supplied roles, namespaces and preview targets on the matching binding.
type Binding struct {
	ID         string            `json:"id"`
	Actor      string            `json:"actor"`
	Claims     map[string]string `json:"claims"`
	Roles      []access.Role     `json:"roles"`
	Namespaces []string          `json:"namespaces,omitempty"`
	Preview    []string          `json:"preview,omitempty"`
	Profiles   []string          `json:"profiles,omitempty"`
}

type binding struct {
	claims map[string]string
	grant  access.Principal
	ttl    time.Duration
}

type policy struct {
	mode       string
	kind       string
	issuer     string
	audience   string
	algorithms []string
	origins    []string
	ttl        time.Duration
	bindings   []binding
}

func makePolicy(c ProviderConfig, mode, kind, audience string) (policy, error) {
	issuerURL, err := endpoint(c.Issuer)
	if err != nil || c.Issuer == "" || issuerURL.RawQuery != "" ||
		!opaqueText(audience, 512) || len(c.Bindings) == 0 || len(c.Bindings) > 256 {
		return policy{}, fmt.Errorf("%w: issuer, audience or bindings", ErrConfiguration)
	}

	p := policy{mode: mode, kind: kind, issuer: c.Issuer, audience: audience}
	defaultSeconds, maxSeconds := 300, 900
	if mode == "browser" {
		defaultSeconds, maxSeconds = 1800, 28800
	}
	seconds := c.MaxSessionSeconds
	if seconds == 0 {
		seconds = defaultSeconds
	}
	if seconds < 1 || seconds > maxSeconds {
		return policy{}, fmt.Errorf("%w: session lifetime", ErrConfiguration)
	}
	p.ttl = time.Duration(seconds) * time.Second

	algorithms := c.Algorithms
	if len(algorithms) == 0 {
		algorithms = []string{"RS256"}
	}
	for _, alg := range algorithms {
		switch alg {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
		default:
			return policy{}, fmt.Errorf("%w: only approved asymmetric algorithms are allowed", ErrConfiguration)
		}
		if slices.Contains(p.algorithms, alg) {
			return policy{}, fmt.Errorf("%w: duplicate signing algorithm", ErrConfiguration)
		}
		p.algorithms = append(p.algorithms, alg)
	}

	p.origins = []string{origin(issuerURL)}
	for _, allowed := range c.AllowedOrigins {
		u, err := endpoint(allowed)
		if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return policy{}, fmt.Errorf("%w: allowed origins must be HTTPS origins", ErrConfiguration)
		}
		if !slices.Contains(p.origins, origin(u)) {
			p.origins = append(p.origins, origin(u))
		}
	}
	slices.Sort(p.algorithms)
	slices.Sort(p.origins)

	ids := map[string]bool{}
	for i, b := range c.Bindings {
		if ids[b.ID] || !validBinding(b, p) {
			return policy{}, fmt.Errorf("%w: invalid or repeated %s binding at index %d", ErrConfiguration, mode, i)
		}
		for _, prior := range p.bindings {
			if compatibleSelectors(prior.claims, b.Claims) {
				return policy{}, fmt.Errorf("%w: %s binding at index %d overlaps an earlier binding", ErrConfiguration, mode, i)
			}
		}
		ids[b.ID] = true
		p.bindings = append(p.bindings, p.materialize(b))
	}
	return p, nil
}

func compatibleSelectors(a, b map[string]string) bool {
	for claim, value := range a {
		if other, ok := b[claim]; ok && other != value {
			return false
		}
	}
	return true
}

func validBinding(b Binding, p policy) bool {
	if !namePattern.MatchString(b.ID) || !opaqueText(b.Actor, 256) || len(b.Roles) == 0 || len(b.Roles) > 7 ||
		len(b.Claims) == 0 || len(b.Claims) > 24 || len(b.Namespaces) > 64 || len(b.Preview) > 64 || len(b.Profiles) > 32 {
		return false
	}
	for key, value := range b.Claims {
		if !claimPattern.MatchString(key) || !opaqueText(value, 1024) ||
			slices.Contains([]string{"aud", "iss", "nbf", "iat", "exp", "nonce", "azp"}, key) {
			return false
		}
	}
	if !unique(b.Roles) || !unique(b.Namespaces) || !unique(b.Profiles) || !unique(b.Preview) {
		return false
	}
	hasAdmin := false
	for _, role := range b.Roles {
		switch role {
		case access.Reader, access.Publisher, access.Evidence, access.DeploymentReporter:
		case access.Admin, access.NamespaceAdmin, access.Approver:
			if p.mode == "workload" {
				return false
			}
			hasAdmin = hasAdmin || role == access.Admin
		default:
			return false
		}
	}
	if len(b.Namespaces) == 0 && !hasAdmin {
		return false
	}
	if (len(b.Profiles) > 0 || len(b.Preview) > 0) &&
		(!slices.Contains(b.Roles, access.Evidence) || len(b.Profiles) == 0 || len(b.Preview) == 0) {
		return false
	}
	for _, n := range append(slices.Clone(b.Namespaces), b.Profiles...) {
		if !namePattern.MatchString(n) {
			return false
		}
	}
	for _, id := range b.Preview {
		if !digestPattern.MatchString(id) {
			return false
		}
	}

	switch p.kind {
	case "github":
		if !numberPattern.MatchString(b.Claims["repository_id"]) ||
			!numberPattern.MatchString(b.Claims["repository_owner_id"]) ||
			b.Claims["workflow_ref"] == "" || b.Claims["ref"] == "" || b.Claims["event_name"] == "" {
			return false
		}
		if slices.Contains(b.Roles, access.Publisher) &&
			(!isRef(b.Claims["ref"]) ||
				!slices.Contains([]string{"push", "workflow_dispatch", "release", "schedule"}, b.Claims["event_name"])) {
			return false
		}
		return true
	case "gitlab":
		return numberPattern.MatchString(b.Claims["job_project_id"]) && numberPattern.MatchString(b.Claims["job_namespace_id"]) &&
			isRef(b.Claims["ref_path"]) && b.Claims["ref_protected"] == "true" && b.Claims["ci_config_ref_uri"] != "" &&
			slices.Contains([]string{"push", "web", "schedule"}, b.Claims["pipeline_source"])
	default:
		return b.Claims["sub"] != ""
	}
}

func isRef(s string) bool {
	return strings.HasPrefix(s, "refs/heads/") || strings.HasPrefix(s, "refs/tags/")
}

func unique[T comparable](list []T) bool {
	seen := map[T]struct{}{}
	for _, item := range list {
		if _, ok := seen[item]; ok {
			return false
		}
		seen[item] = struct{}{}
	}
	return true
}

func (p policy) materialize(b Binding) binding {
	roles, namespaces := slices.Clone(b.Roles), slices.Clone(b.Namespaces)
	preview, profiles := slices.Clone(b.Preview), slices.Clone(b.Profiles)
	claims := make(map[string]string, len(b.Claims))
	for k, v := range b.Claims {
		claims[k] = v
	}
	slices.Sort(roles)
	slices.Sort(namespaces)
	slices.Sort(preview)
	slices.Sort(profiles)
	canonical := Binding{ID: b.ID, Actor: b.Actor, Claims: claims, Roles: roles, Namespaces: namespaces, Preview: preview, Profiles: profiles}
	subject := struct {
		Mode       string
		Kind       string
		Issuer     string
		Audience   string
		Algorithms []string
		Origins    []string
		Lifetime   int64
		Binding    Binding
	}{p.mode, p.kind, p.issuer, p.audience, p.algorithms, p.origins, int64(p.ttl / time.Second), canonical}
	encoded, err := json.Marshal(subject)
	if err != nil {
		// All fields are bounded JSON primitives, string maps, or string slices.
		panic("identity: non-JSON binding fingerprint")
	}
	sum := sha256.Sum256(encoded)
	id := "oidc:" + p.mode + ":" + b.ID + ":" + hex.EncodeToString(sum[:])
	return binding{claims: claims, ttl: p.ttl, grant: access.Principal{
		ID: id, Actor: b.Actor, Roles: roles, Namespaces: namespaces, Preview: preview, Profiles: profiles,
	}}
}

func opaqueText(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\x00\r\n\t") && strings.TrimSpace(s) == s
}

func endpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.ForceQuery || u.Opaque != "" {
		return nil, ErrConfiguration
	}
	return u, nil
}

func origin(u *url.URL) string { return u.Scheme + "://" + strings.ToLower(u.Host) }
