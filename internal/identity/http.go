package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Challenge struct {
	State     string    `json:"state"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
	Issuer    string    `json:"issuer"`
	ClientID  string    `json:"client_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// BrowserStart builds an authorization request for the pinned client and
// redirect. The caller must protect the returned challenge in browser-bound
// server state or a sealed Secure, HttpOnly cookie and consume it on callback.
func (s *Service) BrowserStart() (string, Challenge, error) {
	if s.browser == nil {
		return "", Challenge{}, ErrDisabled
	}
	c := Challenge{State: rand.Text(), Nonce: rand.Text(), Verifier: oauth2.GenerateVerifier(), Issuer: s.browser.issuer,
		ClientID: s.browser.audience, ExpiresAt: s.now().Add(5 * time.Minute)}
	authURL := s.oauth.AuthCodeURL(c.State, oidc.Nonce(c.Nonce), oauth2.S256ChallengeOption(c.Verifier))
	return authURL, c, nil
}

// BrowserFinish exchanges one code with the configured token endpoint. The app
// must pass only the challenge recovered from the initiating browser's state.
func (s *Service) BrowserFinish(ctx context.Context, code, returnedState string, c Challenge) (access.Principal, error) {
	if s.browser == nil {
		return access.Principal{}, ErrDisabled
	}
	now := s.now()
	if !opaqueText(code, 4096) || !sameSecret(c.State, returnedState) || !opaqueText(c.Nonce, 128) ||
		len(c.Verifier) < 43 || len(c.Verifier) > 128 ||
		!c.ExpiresAt.After(now) || c.ExpiresAt.After(now.Add(5*time.Minute)) ||
		c.Issuer != s.browser.issuer || c.ClientID != s.browser.audience {
		return access.Principal{}, ErrAuthentication
	}
	token, err := s.oauth.Exchange(oidc.ClientContext(ctx, s.browser.client), code, oauth2.VerifierOption(c.Verifier))
	if err != nil {
		// Upstream errors can contain submitted credentials or provider bodies.
		// Do not return or log them at this trust boundary.
		var retrieval *oauth2.RetrieveError
		if errors.As(err, &retrieval) && retrieval.Response != nil && retrieval.Response.StatusCode >= 500 {
			return access.Principal{}, ErrUnavailable
		}
		return access.Principal{}, ErrAuthentication
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		return access.Principal{}, ErrAuthentication
	}
	return s.browser.authenticate(ctx, raw, c.Nonce, token.AccessToken, s.now())
}

func sameSecret(a, b string) bool { return a != "" && b != "" && hmac.Equal([]byte(a), []byte(b)) }

type originTransport struct {
	base    http.RoundTripper
	origins []string
}

func (t originTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !permitted(req.URL.String(), t.origins) {
		return nil, ErrConfiguration
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	const maxProviderResponse = 1 << 20
	if resp.ContentLength > maxProviderResponse {
		resp.Body.Close()
		return nil, ErrUnavailable
	}
	resp.Body = limitedBody{Reader: io.LimitReader(resp.Body, maxProviderResponse+1), Closer: resp.Body}
	return resp, nil
}

type limitedBody struct {
	io.Reader
	io.Closer
}

func boundedClient(base *http.Client, origins []string) *http.Client {
	var transport http.RoundTripper = http.DefaultTransport
	timeout := 10 * time.Second
	if base != nil {
		if base.Transport != nil {
			transport = base.Transport
		}
		if base.Timeout > 0 && base.Timeout < timeout {
			timeout = base.Timeout
		}
	}
	return &http.Client{Transport: originTransport{transport, slices.Clone(origins)}, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func permitted(raw string, origins []string) bool {
	u, err := endpoint(raw)
	return err == nil && slices.Contains(origins, origin(u))
}
