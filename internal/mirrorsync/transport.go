package mirrorsync

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type upstreamTransport struct {
	http *http.Transport
}

func newUpstreamTransport() *upstreamTransport {
	return &upstreamTransport{http: &http.Transport{
		DialContext: dialPublic, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second, IdleConnTimeout: 30 * time.Second,
		MaxResponseHeaderBytes: 32 << 10, MaxIdleConns: 8, MaxConnsPerHost: 4,
	}}
}

var blockedAddressRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicIP(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.Is6() && !globalIPv6.Contains(address) {
		return false
	}
	for _, block := range blockedAddressRanges {
		if block.Contains(address) {
			return false
		}
	}
	return true
}

func dialPublic(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || !validHost(host) {
		return nil, ErrUnverified
	}
	dialContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(dialContext, "ip", host)
	if err != nil || len(addresses) == 0 {
		return nil, ErrUnavailable
	}
	for _, ip := range addresses {
		if !publicIP(ip) {
			return nil, ErrUnverified
		}
	}
	dialer := net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	for _, ip := range addresses {
		// Dial exactly the IP checked above. net/http still verifies the TLS
		// certificate against the original hostname in the HTTPS URL.
		conn, err := dialer.DialContext(dialContext, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, ErrUnavailable
}

type allowedURL func(*url.URL) bool

func allowedEndpoints(endpoints []Endpoint) allowedURL {
	return func(u *url.URL) bool {
		for _, endpoint := range endpoints {
			if "https://"+u.Host == endpoint.Origin &&
				(strings.HasPrefix(u.Path, endpoint.PathPrefix) || u.Path == strings.TrimSuffix(endpoint.PathPrefix, "/")) {
				return true
			}
		}
		return false
	}
}

func verifyURL(u *url.URL, allowed allowedURL) error {
	if u == nil || u.Scheme != "https" || !validHost(u.Host) || u.User != nil ||
		u.Opaque != "" || u.Fragment != "" || u.RawPath != "" || !validPath(u.Path) ||
		len(u.RawQuery) > 8192 || !allowed(u) {
		return fmt.Errorf("%w: URL is outside the configured HTTPS scope", ErrUnverified)
	}
	return nil
}

func resolveURL(base *url.URL, reference string, allowed allowedURL) (*url.URL, error) {
	ref, err := url.Parse(reference)
	if err != nil || reference == "" {
		return nil, fmt.Errorf("%w: missing or malformed upstream URL", ErrUnverified)
	}
	// Refuse ambiguous path syntax before resolution can canonicalize it.
	if ref.RawPath != "" {
		return nil, fmt.Errorf("%w: encoded upstream URL path", ErrUnverified)
	}
	u := base.ResolveReference(ref)
	if err := verifyURL(u, allowed); err != nil {
		return nil, err
	}
	return u, nil
}

type upstreamBody struct {
	io.ReadCloser
	URL  *url.URL
	Size int64
}

func (t *upstreamTransport) get(ctx context.Context, location *url.URL, allowed allowedURL, limit int64, phase string) (upstreamBody, error) {
	if err := verifyURL(location, allowed); err != nil {
		return upstreamBody{}, err
	}
	client := &http.Client{
		Transport: t.http,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 4 {
				return fmt.Errorf("%w: upstream redirect limit exceeded", ErrUnverified)
			}
			// Artifact URLs can contain signed CDN query parameters.
			req.Header.Del("Referer")
			return verifyURL(req.URL, allowed)
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return upstreamBody{}, fmt.Errorf("%w: malformed %s URL", ErrUnverified, phase)
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "InfraCairn/provider-mirror")
	response, err := client.Do(request)
	if err != nil {
		if errors.Is(err, ErrUnverified) {
			return upstreamBody{}, fmt.Errorf("%w: %s left its authorized scope", ErrUnverified, phase)
		}
		var tlsError *tls.CertificateVerificationError
		if errors.As(err, &tlsError) {
			return upstreamBody{}, fmt.Errorf("%w: %s failed HTTPS certificate verification", ErrUnverified, phase)
		}
		return upstreamBody{}, transportError(ctx, phase)
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			return upstreamBody{}, fmt.Errorf("%w: %s returned HTTP %d", ErrUpstreamNotFound, phase, response.StatusCode)
		}
		return upstreamBody{}, fmt.Errorf("%w: %s returned HTTP %d", ErrUnavailable, phase, response.StatusCode)
	}
	encoding := response.Header.Get("Content-Encoding")
	if encoding != "" && encoding != "identity" || response.ContentLength > limit {
		response.Body.Close()
		return upstreamBody{}, fmt.Errorf("%w: %s has disallowed encoding or size", ErrUnverified, phase)
	}
	return upstreamBody{ReadCloser: response.Body, URL: response.Request.URL, Size: response.ContentLength}, nil
}

func (t *upstreamTransport) readJSON(ctx context.Context, location *url.URL, allowed allowedURL, limit int64, phase string, target any) (*url.URL, error) {
	response, err := t.get(ctx, location, allowed, limit, phase)
	if err != nil {
		return nil, err
	}
	defer response.Close()
	data, err := io.ReadAll(io.LimitReader(response, limit+1))
	if err != nil {
		return nil, transportError(ctx, phase)
	}
	if int64(len(data)) > limit || json.Unmarshal(data, target) != nil {
		return nil, fmt.Errorf("%w: invalid or oversized %s JSON", ErrUnverified, phase)
	}
	return response.URL, nil
}

func transportError(ctx context.Context, phase string) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %s exceeded the sync deadline: %w", ErrUnavailable, phase, context.DeadlineExceeded)
	}
	return fmt.Errorf("%w: %s transport failed", ErrUnavailable, phase)
}
