package vcs

import (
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
	"slices"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func fixtureResponse(r *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}
}

func checkJWT(t *testing.T, pub *rsa.PublicKey, credential string, now time.Time) {
	t.Helper()
	pieces := strings.Split(strings.TrimPrefix(credential, "Bearer "), ".")
	if len(pieces) != 3 {
		t.Fatal("installation request omitted app JWT")
	}
	b64 := base64.RawURLEncoding
	raw, err := b64.DecodeString(pieces[1])
	if err != nil {
		t.Fatal("invalid fixture JWT payload")
	}
	var claims struct {
		Issuer  string `json:"iss"`
		Issued  int64  `json:"iat"`
		Expires int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Issuer != "441" ||
		claims.Issued != now.Add(-time.Minute).Unix() || claims.Expires != now.Add(5*time.Minute).Unix() {
		t.Fatal("JWT claims did not match the authorized identity and time")
	}
	signature, err := b64.DecodeString(pieces[2])
	sum := sha256.Sum256([]byte(pieces[0] + "." + pieces[1]))
	if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], signature) != nil {
		t.Fatal("invalid RS256 signature")
	}
}

func TestGitHubAppClientScopesTokenAndPinsAnnotatedTag(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g, err := NewGitHub("441", pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	g.now = func() time.Time { return now }
	tag := "network/v1.2.3"
	token := "fixture-installation"
	base := "/repos/owner/infra"
	annotated := strings.Repeat("c", 40)
	downloadPath := "/owner/infra/legacy.zip/" + testSHA
	repoID := int64(21)
	archiveHost := "codeload.github.com"
	tagCommit := testSHA
	tokenStatus := http.StatusCreated
	var requests []string
	g.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		if r.URL.Host == "codeload.github.com" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" ||
				r.URL.Path != downloadPath || r.URL.Query().Get("token") != "fixture-signed-location" {
				return nil, errors.New("private archive response crossed its credential boundary")
			}
			return fixtureResponse(r, 200, "zip bytes"), nil
		}
		if r.URL.Host != "api.github.com" || r.Header.Get("X-GitHub-Api-Version") != apiVersion {
			return nil, errors.New("request left the GitHub REST API")
		}
		if r.URL.Path == "/app/installations/11/access_tokens" {
			checkJWT(t, &key.PublicKey, r.Header.Get("Authorization"), now)
			var scope struct {
				Repositories []int64           `json:"repository_ids"`
				Permissions  map[string]string `json:"permissions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&scope); err != nil ||
				!slices.Equal(scope.Repositories, []int64{21}) || len(scope.Permissions) != 1 ||
				scope.Permissions["contents"] != "read" {
				return nil, errors.New("installation token requested broader authority")
			}
			return fixtureResponse(r, tokenStatus, fmt.Sprintf(`{"token":"%s","expires_at":%q,"permissions":{"contents":"read","metadata":"read"}}`,
				token, now.Add(time.Hour).Format(time.RFC3339))), nil
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			return nil, errors.New("repository request lacked scoped credential")
		}
		switch r.URL.Path {
		case base:
			return fixtureResponse(r, 200, fmt.Sprintf(`{"id":%d,"full_name":"owner/infra"}`, repoID)), nil
		case base + "/git/ref/tags/" + tag:
			return fixtureResponse(r, 200, fmt.Sprintf(`{"ref":"refs/tags/%s","object":{"type":"tag","sha":"%s"}}`, tag, annotated)), nil
		case base + "/git/tags/" + annotated:
			return fixtureResponse(r, 200, fmt.Sprintf(`{"sha":"%s","object":{"type":"commit","sha":"%s"}}`, annotated, tagCommit)), nil
		case base + "/zipball/" + testSHA:
			download := fixtureResponse(r, 302, "")
			download.Header.Set("Location", "https://"+archiveHost+downloadPath+"?token=fixture-signed-location")
			return download, nil
		default:
			return nil, errors.New("unexpected GitHub API path")
		}
	})
	ctx := context.Background()
	commit, body, err := g.Archive(ctx, testBinding, tag, testSHA)
	if err != nil || commit != testSHA {
		t.Fatalf("fetch exact commit: %v", err)
	}
	bytes, err := io.ReadAll(body)
	body.Close()
	if err != nil || string(bytes) != "zip bytes" || len(requests) != 6 {
		t.Fatalf("wrong GitHub request chain: %d requests", len(requests))
	}
	requests = nil
	archiveHost = "private-location.invalid"
	if _, _, err := g.Archive(ctx, testBinding, tag, testSHA); !errors.Is(err, ErrSourceInvalid) || len(requests) != 5 {
		t.Fatalf("off-origin redirect was followed: %v, %d requests", err, len(requests))
	}
	requests = nil
	tagCommit = testSHA2
	if _, _, err := g.Archive(ctx, testBinding, tag, testSHA); !errors.Is(err, ErrTagChanged) || len(requests) != 4 {
		t.Fatalf("moved tag was read: %v, %d requests", err, len(requests))
	}
	requests = nil
	repoID++
	if _, _, err := g.Archive(ctx, testBinding, tag, testSHA); !errors.Is(err, ErrRepositoryChanged) || len(requests) != 2 {
		t.Fatalf("repository reassignment was not detected: %v, %d requests", err, len(requests))
	}
	requests = nil
	tokenStatus = http.StatusForbidden
	if _, _, err := g.Archive(ctx, testBinding, tag, testSHA); !errors.Is(err, ErrSourceAuthorization) || len(requests) != 1 {
		t.Fatalf("lost installation access was not detected: %v, %d requests", err, len(requests))
	}
}
