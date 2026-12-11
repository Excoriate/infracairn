// infracairn-health is the loopback-only readiness probe shipped in the OCI image.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"
)

type settings struct {
	listen    string
	publicURL string
	certFile  string
	keyFile   string
	caFile    string
}

func loopbackAddress(listen string) (string, error) {
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", errors.New("invalid registry listen address")
	}
	if value, err := strconv.Atoi(port); err != nil || value < 1 || value > 65535 {
		return "", errors.New("invalid registry listen port")
	}
	switch host {
	case "", "0.0.0.0", "localhost":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	address, err := netip.ParseAddr(host)
	if err != nil || !address.IsLoopback() || address.Zone() != "" {
		return "", errors.New("registry listen address has no local loopback target")
	}
	return net.JoinHostPort(address.String(), port), nil
}

func registryURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("direct TLS requires a canonical HTTPS registry URL")
	}
	return u, nil
}

func additionalRoots(path string) (*x509.CertPool, error) {
	const limit = 1 << 20
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("health CA must be a regular PEM file up to 1 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open health CA")
	}
	defer file.Close()
	pem, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(pem) > limit {
		return nil, errors.New("could not read bounded health CA")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, errors.New("could not load system trust roots")
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("health CA file contains no usable PEM certificate")
	}
	return roots, nil
}

func check(s settings) error {
	loopback, err := loopbackAddress(s.listen)
	if err != nil {
		return err
	}
	if (s.certFile == "") != (s.keyFile == "") {
		return errors.New("direct TLS requires both registry certificate and key")
	}
	target := url.URL{Scheme: "http", Host: loopback, Path: "/readyz"}
	var tlsConfig *tls.Config
	var canonicalHost string
	if s.certFile != "" {
		public, err := registryURL(s.publicURL)
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{ServerName: public.Hostname(), MinVersion: tls.VersionTLS12}
		if s.caFile != "" {
			tlsConfig.RootCAs, err = additionalRoots(s.caFile)
			if err != nil {
				return err
			}
		}
		target.Scheme, canonicalHost = "https", public.Host
	}

	// The transport has no proxy. Its URL always carries a literal loopback
	// address, while TLS verifies the configured public hostname.
	transport := &http.Transport{TLSClientConfig: tlsConfig}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:       2 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return errors.New("could not create readiness request")
	}
	if canonicalHost != "" {
		req.Host = canonicalHost
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("registry is unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("registry returned HTTP %d", res.StatusCode)
	}
	return nil
}

func main() {
	s := settings{
		listen:    os.Getenv("INFRACAIRN_LISTEN"),
		publicURL: os.Getenv("INFRACAIRN_PUBLIC_URL"),
		certFile:  os.Getenv("INFRACAIRN_TLS_CERT_FILE"),
		keyFile:   os.Getenv("INFRACAIRN_TLS_KEY_FILE"),
		caFile:    os.Getenv("INFRACAIRN_HEALTH_CA_FILE"),
	}
	if err := check(s); err != nil {
		fmt.Fprintln(os.Stderr, "health probe:", err)
		os.Exit(1)
	}
}
