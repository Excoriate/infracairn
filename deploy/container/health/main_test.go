package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func authority(t *testing.T, name string) (*x509.Certificate, ed25519.PrivateKey, string) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return cert, key, path
}

func certificate(t *testing.T, name string, root *x509.Certificate, signingKey ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, public, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestDirectTLSUsesLoopbackAndVerifiesCanonicalHostname(t *testing.T) {
	const domain = "registry.health-fixture.invalid"
	root, private, ca := authority(t, "fixture issuer")
	_, _, unrelated := authority(t, "unrelated issuer")
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/readyz" || r.Host != domain || r.TLS.ServerName != domain {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate(t, domain, root, private)}}
	server.StartTLS()
	t.Cleanup(server.Close)

	input := settings{
		listen: server.Listener.Addr().String(), publicURL: "https://" + domain,
		certFile: "mounted-server-cert", keyFile: "mounted-server-key", caFile: ca,
	}
	if err := check(input); err != nil {
		t.Fatalf("direct TLS with matching roots and hostname failed: %v", err)
	}
	for _, negative := range []struct {
		name, roots, origin string
	}{
		{"unrelated CA", unrelated, input.publicURL},
		{"untrusted default roots", "", input.publicURL},
		{"wrong canonical hostname", ca, "https://other.health-fixture.invalid"},
	} {
		t.Run(negative.name, func(t *testing.T) {
			n := input
			n.caFile, n.publicURL = negative.roots, negative.origin
			if err := check(n); err == nil {
				t.Fatal("untrusted peer reached a successful readiness check")
			}
		})
	}
	if requests.Load() != 1 {
		t.Fatalf("invalid TLS peer reached the HTTP handler: %d requests", requests.Load())
	}
}

func TestPlaintextBehindIngressAndNoRedirect(t *testing.T) {
	var external atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		external.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectTarget.Close)

	var redirect atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" || r.TLS != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if redirect.Load() {
			http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	input := settings{listen: server.Listener.Addr().String(), publicURL: "https://ingress.example.test"}
	if err := check(input); err != nil {
		t.Fatalf("plaintext service behind HTTPS ingress failed: %v", err)
	}
	redirect.Store(true)
	if err := check(input); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatal("health probe did not refuse a readiness redirect")
	}
	if external.Load() != 0 {
		t.Fatal("readiness redirect escaped the configured endpoint")
	}
}

func TestHealthConfigurationRefusesUnsafeAddressAndPartialTLS(t *testing.T) {
	for input, expected := range map[string]string{
		"": "127.0.0.1:8080", ":9000": "127.0.0.1:9000",
		"0.0.0.0:8123": "127.0.0.1:8123", "[::]:8443": "[::1]:8443",
		"localhost:9443": "127.0.0.1:9443", "127.0.0.2:8086": "127.0.0.2:8086",
	} {
		if address, err := loopbackAddress(input); err != nil || address != expected {
			t.Fatalf("listen %q resolved to %q (%v), want %q", input, address, err, expected)
		}
	}
	for _, input := range []string{"192.0.2.1:8080", "outside.example:8080", "[2001:db8::1]:443", ":0", ":65536"} {
		if _, err := loopbackAddress(input); err == nil {
			t.Fatalf("invalid or non-loopback listen accepted: %q", input)
		}
	}
	if err := check(settings{certFile: "only-certificate"}); err == nil ||
		!strings.Contains(err.Error(), "certificate and key") {
		t.Fatal("partial direct TLS configuration was not rejected explicitly")
	}
	for _, origin := range []string{"", "http://registry.example", "https://registry.example/invalid", "https://registry.example?x=1"} {
		if _, err := registryURL(origin); err == nil {
			t.Fatalf("invalid direct TLS origin accepted: %q", origin)
		}
	}
}
