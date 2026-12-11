package mirrorsync

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	fixtureRegistry = "https://registry.example.com"
	fixtureAssets   = "https://assets.example.com"
	metadataPath    = "/v1/providers/fixture/random"
	archivePath     = "/releases/random/1.2.3/"
)

type signedFixture struct {
	intent    Intent
	key       upstreamKey
	sums, sig []byte
	archives  map[string][]byte
}

func testFixture(t *testing.T, changed bool) signedFixture {
	t.Helper()
	intent := Intent{
		ID: "fixture-random-1-2-3", Origin: "registry.example.com", Namespace: "fixture",
		Name: "random", Version: "1.2.3",
		Platforms:         []Target{{OS: "linux", Arch: "amd64"}, {OS: "darwin", Arch: "arm64"}},
		RegistryEndpoints: []Endpoint{{Origin: fixtureRegistry, PathPrefix: "/v1/providers/"}},
		ArtifactEndpoints: []Endpoint{{Origin: fixtureAssets, PathPrefix: archivePath}},
	}
	config := &packet.Config{DefaultHash: crypto.SHA256, RSABits: 2048}
	key, err := openpgp.NewEntity("Mirror fixture", "", "fixture@example.com", config)
	if err != nil {
		t.Fatal(err)
	}
	intent.SignerFingerprints = []string{strings.ToUpper(hex.EncodeToString(key.PrimaryKey.Fingerprint))}
	var public bytes.Buffer
	writer, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(key.Serialize(writer), writer.Close()); err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	archives := map[string][]byte{}
	for _, platform := range intent.Platforms {
		buf := new(bytes.Buffer)
		archive := zip.NewWriter(buf)
		header := &zip.FileHeader{Name: "terraform-provider-random_v1.2.3", Method: zip.Store}
		header.SetMode(0o755)
		executable, err := archive.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(executable, "inert fixture %s changed=%v", platform, changed); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		filename := intent.archiveName(platform)
		archives[filename] = buf.Bytes()
		fmt.Fprintf(&sums, "%s  %s\n", catalog.Digest(buf.Bytes()), filename)
	}
	var sig bytes.Buffer
	if err := openpgp.DetachSign(&sig, key, strings.NewReader(sums.String()), config); err != nil {
		t.Fatal(err)
	}
	return signedFixture{
		intent: intent, key: upstreamKey{ID: fmt.Sprintf("%016X", key.PrimaryKey.KeyId), Armor: public.String()},
		sums: []byte(sums.String()), sig: sig.Bytes(), archives: archives,
	}
}

func (f signedFixture) upstream(t *testing.T, behavior string) (*httptest.Server, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var requests, disallowed atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("ambient credential or referrer was forwarded upstream")
		}
		switch {
		case r.Host == "registry.example.com" && r.URL.Path == discoveryPath:
			if behavior == "timeout" {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"providers.v1": "/v1/providers"})
		case r.Host == "registry.example.com" && r.URL.Path == metadataPath+"/versions":
			if behavior == "unavailable" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			version := f.intent.Version
			if behavior == "missing" {
				version = "9.0.0"
			}
			// The provider protocol allows the index to omit protocols and
			// platforms, so rely on package metadata for both in this fixture.
			_ = json.NewEncoder(w).Encode(map[string]any{"versions": []map[string]string{{"version": version}}})
		case r.Host == "registry.example.com" && strings.HasPrefix(r.URL.Path, metadataPath+"/1.2.3/download/"):
			parts := strings.Split(r.URL.Path, "/")
			target := Target{OS: parts[len(parts)-2], Arch: parts[len(parts)-1]}
			name := f.intent.archiveName(target)
			body := f.archives[name]
			if body == nil {
				t.Errorf("requested platform outside the configured release: %s", target)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			digest := catalog.Digest(body)
			if behavior == "wrong-signed-entry" {
				digest = catalog.Digest([]byte("modified archive"))
			}
			metadata := packageDocument{
				OS: target.OS, Arch: target.Arch, Filename: name, Protocols: []string{"5.0"},
				ArchiveURL:  fixtureAssets + archivePath + "redirect-" + name + "?fixture=cdn",
				ChecksumURL: fixtureAssets + archivePath + "sums", SignatureURL: fixtureAssets + archivePath + "sig",
				Digest: digest,
			}
			if behavior == "wrong-platform" {
				metadata.Arch = "s390x"
			}
			metadata.SigningKeys.Public = []upstreamKey{f.key}
			_ = json.NewEncoder(w).Encode(metadata)
		case r.Host == "assets.example.com" && strings.HasPrefix(r.URL.Path, archivePath):
			resource := strings.TrimPrefix(r.URL.Path, archivePath)
			switch {
			case resource == "sums":
				_, _ = w.Write(f.sums)
			case resource == "sig":
				if behavior == "bad-signature" {
					_, _ = w.Write([]byte("invalid detached signature"))
					return
				}
				_, _ = w.Write(f.sig)
			case strings.HasPrefix(resource, "redirect-"):
				if behavior == "bad-redirect" {
					http.Redirect(w, r, fixtureAssets+"/unapproved/file?fixture=secret-cdn-value", http.StatusFound)
					return
				}
				http.Redirect(w, r, archivePath+strings.TrimPrefix(resource, "redirect-"), http.StatusFound)
			default:
				if behavior == "tampered-archive" || behavior == "wrong-signed-entry" {
					_, _ = w.Write([]byte("modified archive"))
					return
				}
				_, _ = w.Write(f.archives[resource])
			}
		default:
			disallowed.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server, &requests, &disallowed
}

func testService(t *testing.T, intent Intent, server *httptest.Server, trust bool) (*Service, *catalog.DB, blob.Store) {
	t.Helper()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(t.TempDir(), "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: intent.Namespace}, "operator"); err != nil {
		t.Fatal(err)
	}
	store, err := blob.OpenStore(t.Context(), blob.Config{Directory: t.TempDir(), Backend: "filesystem"})
	if err != nil {
		t.Fatal(err)
	}
	service, err := New(Config{DB: db, Blobs: store, Intents: []Intent{intent}})
	if err != nil {
		t.Fatal(err)
	}
	pointAtFixture(t, service, server, trust)
	return service, db, store
}

func pointAtFixture(t *testing.T, service *Service, server *httptest.Server, trust bool) {
	t.Helper()
	service.transport.http.CloseIdleConnections()
	service.transport = newUpstreamTransport()
	transport := service.transport.http
	t.Cleanup(transport.CloseIdleConnections)
	if trust {
		certs := x509.NewCertPool()
		certs.AddCert(server.Certificate())
		transport.TLSClientConfig = &tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12}
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !slices.Contains([]string{"registry.example.com:443", "assets.example.com:443"}, address) {
			t.Errorf("server attempted an unexpected upstream address")
			return nil, ErrUnverified
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
}

func TestSyncStagesImmutableUpstreamBytes(t *testing.T) {
	fixture := testFixture(t, false)
	server, _, disallowed := fixture.upstream(t, "")
	service, db, store := testService(t, fixture.intent, server, true)
	first, err := service.Sync(t.Context(), fixture.intent.ID, "operator")
	if err != nil {
		t.Fatal(err)
	}
	manifest := first.Release.Manifest
	if !first.Created || first.Release.Access != catalog.Candidate || manifest.Address != fixture.intent.Address() ||
		manifest.Version != fixture.intent.Version || len(manifest.Platforms) != 2 || len(manifest.Protocols) != 1 ||
		manifest.Key.Fingerprint != fixture.intent.SignerFingerprints[0] || disallowed.Load() != 0 {
		t.Fatalf("unexpected staged release: %+v", first.Release)
	}
	for _, platform := range manifest.Platforms {
		body, err := store.Open(t.Context(), platform.Archive.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(body)
		if err := errors.Join(err, body.Close()); err != nil || !bytes.Equal(got, fixture.archives[platform.Archive.Filename]) {
			t.Fatalf("stored bytes differ from upstream ZIP: %v", err)
		}
	}
	retry, err := service.Sync(t.Context(), fixture.intent.ID, "operator")
	if err != nil || retry.Created || retry.Release.Digest != first.Release.Digest {
		t.Fatalf("identical retry changed the catalog release: %+v, %v", retry, err)
	}
	changed := testFixture(t, true)
	other, _, _ := changed.upstream(t, "")
	nextIntent := fixture.intent
	nextIntent.SignerFingerprints = changed.intent.SignerFingerprints
	next, err := New(Config{DB: db, Blobs: store, Intents: []Intent{nextIntent}})
	if err != nil {
		t.Fatal(err)
	}
	pointAtFixture(t, next, other, true)
	if _, err := next.Sync(t.Context(), fixture.intent.ID, "operator"); !errors.Is(err, catalog.ErrConflict) {
		t.Fatalf("changed upstream version did not conflict: %v", err)
	}
	loaded, err := db.Get(t.Context(), first.Release.ID)
	if err != nil || loaded.Digest != first.Release.Digest {
		t.Fatalf("conflicting sync changed established bytes: %+v, %v", loaded, err)
	}
}

func TestSyncRejectsUnsafeOrUnavailableInputs(t *testing.T) {
	fixture := testFixture(t, false)
	cases := []struct {
		name        string
		want        error
		requestFree bool
	}{
		{"wrong-signed-entry", ErrUnverified, false},
		{"bad-signature", ErrUnverified, false},
		{"wrong-key", ErrUnverified, false},
		{"bad-redirect", ErrUnverified, false},
		{"untrusted-tls", ErrUnverified, true},
		{"tampered-archive", ErrUnverified, false},
		{"wrong-platform", ErrUnverified, false},
		{"unavailable", ErrUnavailable, false},
		{"timeout", ErrUnavailable, false},
		{"missing", ErrUpstreamNotFound, false},
		{"suppressed", ErrSuppressed, true},
		{"unknown", ErrUnknownIntent, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			intent := fixture.intent
			if tc.name == "wrong-key" {
				intent.SignerFingerprints = []string{strings.Repeat("B", 40)}
			}
			intent.Suppressed = tc.name == "suppressed"
			server, requests, disallowed := fixture.upstream(t, tc.name)
			service, db, _ := testService(t, intent, server, tc.name != "untrusted-tls")
			ctx := t.Context()
			if tc.name == "timeout" {
				timed, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
				ctx = timed
			}
			id := intent.ID
			if tc.name == "unknown" {
				id = "absent"
			}
			if _, err := service.Sync(ctx, id, "operator"); !errors.Is(err, tc.want) ||
				strings.Contains(fmt.Sprint(err), "secret-cdn-value") {
				t.Fatalf("wanted sanitized %v, got %v", tc.want, err)
			}
			if disallowed.Load() != 0 || tc.requestFree && requests.Load() != 0 {
				t.Fatalf("a denied request reached upstream: %d allowed, %d disallowed", requests.Load(), disallowed.Load())
			}
			id = (catalog.Manifest{Address: intent.Address(), Version: intent.Version}).ID()
			if _, err := db.Get(t.Context(), id); !errors.Is(err, catalog.ErrNotFound) {
				t.Fatalf("failed sync wrote a release: %v", err)
			}
		})
	}
}

func TestPublicAddressBoundary(t *testing.T) {
	for _, denied := range []string{"127.0.0.1", "10.0.0.2", "100.64.0.2", "169.254.169.254",
		"192.0.2.1", "::1", "::ffff:10.0.0.2", "64:ff9b::a00:2", "2002:a00:2::1", "fc00::1"} {
		if publicIP(netip.MustParseAddr(denied)) {
			t.Errorf("accepted private or reserved destination %s", denied)
		}
	}
	for _, allowed := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(allowed)) {
			t.Errorf("rejected global unicast destination %s", allowed)
		}
	}
}
