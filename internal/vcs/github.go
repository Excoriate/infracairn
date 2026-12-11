package vcs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const apiVersion = "2026-03-10"

var (
	ErrSourceAuthorization = errors.New("github_authorization_changed")
	ErrRepositoryChanged   = errors.New("github_repository_changed")
	ErrTagChanged          = errors.New("github_tag_changed")
	ErrSourceUnavailable   = errors.New("github_temporarily_unavailable")
	ErrSourceInvalid       = errors.New("github_invalid_response")
)

// Source resolves an observed push to an exact commit and supplies its repository ZIP.
type Source interface {
	Archive(ctx context.Context, binding Binding, tag, observedSHA string) (string, io.ReadCloser, error)
}

type GitHub struct {
	appID       string
	key         *rsa.PrivateKey
	api         *url.URL
	archiveHost string
	client      *http.Client
	now         func() time.Time
}

// NewGitHub configures the GitHub.com REST source. App ID or client ID is accepted.
func NewGitHub(appID string, privateKeyPEM []byte) (*GitHub, error) {
	if strings.TrimSpace(appID) != appID || appID == "" || len(appID) > 80 {
		return nil, errors.New("invalid GitHub App ID")
	}
	key, err := parseRSA(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	api, _ := url.Parse("https://api.github.com")
	return &GitHub{
		appID: appID, key: key, api: api, archiveHost: "codeload.github.com", now: time.Now,
		client: &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

func parseRSA(raw []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("provide one GitHub App RSA private key")
	}
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		value, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = value.(*rsa.PrivateKey)
	}
	if key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errors.New("invalid GitHub App RSA private key")
	}
	return key, nil
}

func (g *GitHub) appJWT() (string, error) {
	t := g.now()
	claims, err := json.Marshal(struct {
		Issuer  string `json:"iss"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}{g.appID, t.Add(-time.Minute).Unix(), t.Add(5 * time.Minute).Unix()})
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding
	payload := b64.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(payload))
	signature, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return payload + "." + b64.EncodeToString(signature), nil
}

func (g *GitHub) request(ctx context.Context, method, endpoint, credential string, body io.Reader) (*http.Response, error) {
	target := *g.api
	target.Path = strings.TrimSuffix(target.Path, "/") + endpoint
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, ErrSourceInvalid
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	result, err := g.client.Do(req)
	if err != nil {
		return nil, ErrSourceUnavailable
	}
	return result, nil
}

func (g *GitHub) installationToken(ctx context.Context, b Binding) (string, error) {
	jwt, err := g.appJWT()
	if err != nil {
		return "", ErrSourceInvalid
	}
	input := fmt.Sprintf(`{"repository_ids":[%d],"permissions":{"contents":"read"}}`, b.RepositoryID)
	res, err := g.request(ctx, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", b.InstallationID),
		jwt, strings.NewReader(input))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		return "", sourceStatus(res, ErrSourceAuthorization)
	}
	var token struct {
		Token       string            `json:"token"`
		Expires     time.Time         `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := decodeGitHub(res.Body, &token); err != nil {
		return "", err
	}
	if token.Token == "" || len(token.Token) > 8192 || strings.ContainsAny(token.Token, "\r\n") ||
		!token.Expires.After(g.now()) || token.Permissions["contents"] != "read" {
		return "", ErrSourceInvalid
	}
	for name, mode := range token.Permissions {
		if mode != "read" || (name != "contents" && name != "metadata") {
			return "", ErrSourceInvalid
		}
	}
	return token.Token, nil
}

func decodeGitHub(body io.Reader, out any) error {
	d := json.NewDecoder(io.LimitReader(body, 2<<20))
	if err := d.Decode(out); err != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		return ErrSourceInvalid
	}
	return nil
}

func sourceStatus(r *http.Response, missing error) error {
	switch {
	case r.StatusCode >= 500, r.StatusCode == http.StatusTooManyRequests,
		r.StatusCode == http.StatusForbidden && (r.Header.Get("X-RateLimit-Remaining") == "0" || r.Header.Get("Retry-After") != ""):
		return ErrSourceUnavailable
	case r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden:
		return ErrSourceAuthorization
	case r.StatusCode == http.StatusMovedPermanently || r.StatusCode == http.StatusNotFound ||
		r.StatusCode == http.StatusGone || r.StatusCode == http.StatusUnprocessableEntity:
		return missing
	default:
		return ErrSourceInvalid
	}
}

func (g *GitHub) get(ctx context.Context, endpoint, token string, missing error, out any) error {
	res, err := g.request(ctx, http.MethodGet, endpoint, token, nil)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return sourceStatus(res, missing)
	}
	return decodeGitHub(res.Body, out)
}

type gitObject struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

func (g *GitHub) peel(ctx context.Context, base, token string, object gitObject) (string, error) {
	for depth := 0; depth <= 5 && tagSHA.MatchString(object.SHA) && object.SHA != emptySHA; depth++ {
		switch object.Type {
		case "commit":
			return object.SHA, nil
		case "tag":
			var annotated struct {
				SHA    string    `json:"sha"`
				Object gitObject `json:"object"`
			}
			if err := g.get(ctx, base+"/git/tags/"+object.SHA, token, ErrTagChanged, &annotated); err != nil {
				return "", err
			}
			if annotated.SHA != object.SHA {
				return "", ErrSourceInvalid
			}
			object = annotated.Object
		default:
			return "", ErrTagChanged
		}
	}
	return "", ErrSourceInvalid
}

func (g *GitHub) Archive(ctx context.Context, b Binding, tag, observedSHA string) (string, io.ReadCloser, error) {
	if !repoName.MatchString(b.Repository) || !cleanPath(tag) || !tagSHA.MatchString(observedSHA) || observedSHA == emptySHA {
		return "", nil, ErrSourceInvalid
	}
	token, err := g.installationToken(ctx, b)
	if err != nil {
		return "", nil, err
	}
	base := "/repos/" + b.Repository
	var repo struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	}
	if err := g.get(ctx, base, token, ErrRepositoryChanged, &repo); err != nil {
		return "", nil, err
	}
	if repo.ID != b.RepositoryID || !strings.EqualFold(repo.FullName, b.Repository) {
		return "", nil, ErrRepositoryChanged
	}
	var ref struct {
		Ref    string    `json:"ref"`
		Object gitObject `json:"object"`
	}
	if err := g.get(ctx, base+"/git/ref/tags/"+tag, token, ErrTagChanged, &ref); err != nil {
		return "", nil, err
	}
	if ref.Ref != "refs/tags/"+tag {
		return "", nil, ErrTagChanged
	}
	commit, err := g.peel(ctx, base, token, ref.Object)
	if err != nil {
		return "", nil, err
	}
	if ref.Object.SHA != observedSHA && commit != observedSHA {
		return "", nil, ErrTagChanged
	}
	res, err := g.request(ctx, http.MethodGet, base+"/zipball/"+commit, token, nil)
	if err != nil {
		return "", nil, err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		return "", nil, sourceStatus(res, ErrTagChanged)
	}
	location, err := res.Location()
	if err != nil || location.Scheme != "https" || location.Host != g.archiveHost ||
		location.User != nil || location.Fragment != "" {
		return "", nil, ErrSourceInvalid
	}
	// The private archive Location is itself a short-lived credential. No API
	// Authorization or Referer header should accompany this independent request.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return "", nil, ErrSourceInvalid
	}
	download, err := g.client.Do(req)
	if err != nil {
		return "", nil, ErrSourceUnavailable
	}
	if download.StatusCode != http.StatusOK {
		download.Body.Close()
		return "", nil, sourceStatus(download, ErrSourceUnavailable)
	}
	return commit, download.Body, nil
}
