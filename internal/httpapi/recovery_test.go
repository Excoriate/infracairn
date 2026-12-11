package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func TestRestoredCatalogRequiresMatchingUnexpiredCheckpointOnEveryDelivery(t *testing.T) {
	const hostname = "restored.example.test"
	now := time.Now().UTC()
	cutoff := now.Add(-time.Hour)
	checkpoint := catalog.Digest([]byte("checkpoint"))
	state := catalog.RecoveryState{Sealed: true, Registry: "cloud", Scope: "north", Origin: hostname, Epoch: 7,
		CheckpointSHA256: checkpoint, SnapshotSHA256: catalog.Digest([]byte("snapshot")),
		Cutoff: cutoff, ExpiresAt: now.Add(time.Hour), InstallSet: true,
		SignerKeyID: "fixture", SignerKeySHA256: catalog.Digest([]byte("fixture-public-key"))}
	trust := catalog.RecoveryTrust{Registry: state.Registry, Scope: state.Scope, Origin: hostname,
		CheckpointSHA256: checkpoint, MinimumEpoch: state.Epoch, MaxPolicyAge: 2 * time.Hour,
		KeySHA256: map[string]string{state.SignerKeyID: state.SignerKeySHA256}}

	dir := t.TempDir()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	objects, err := blob.OpenStore(t.Context(), blob.Config{Directory: filepath.Join(dir, "blobs")})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("expected restored bytes")
	manifest := catalog.Manifest{Address: catalog.Address{Kind: catalog.Module, Namespace: "sample", Name: "app", System: "aws"},
		Version: "1.0.0", Archive: &catalog.Artifact{Filename: "app.zip", Size: int64(len(body)), SHA256: catalog.Digest(body)}}
	encoded, err := json.Marshal(manifest.Normalize())
	if err != nil {
		t.Fatal(err)
	}
	release := catalog.Release{ID: manifest.ID(), Digest: catalog.Digest(encoded), Manifest: manifest,
		Access: catalog.Active, CreatedAt: cutoff.Add(-time.Hour), PublishedAt: cutoff.Add(-time.Minute), Publisher: "fixture",
		NamespaceOpen: true}
	if err := objects.Put(t.Context(), manifest.Archive.SHA256, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	applied, err := db.ApplyRecovery(t.Context(), catalog.RecoveryInput{State: state,
		Namespaces: []catalog.Namespace{{Name: "sample", Public: true}}, Releases: []catalog.Release{release}}, trust, "fixture")
	if err != nil || !applied {
		t.Fatalf("admission: %v, %v", applied, err)
	}
	directory, err := access.NewDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(bytes.Repeat([]byte{0xa5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	base := "https://" + hostname
	makeRegistry := func(trusted *catalog.RecoveryTrust, origin string) http.Handler {
		t.Helper()
		handler, err := New(Config{DB: db, Blobs: objects, Auth: directory, Seal: seal, BaseURL: origin, RecoveryTrust: trusted})
		if err != nil {
			t.Fatal(err)
		}
		return handler
	}
	get := func(handler http.Handler, path string) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, base+path, nil))
		return recorder
	}
	const native = "/v1/modules/sample/app/aws/1.0.0/download"
	live := makeRegistry(&trust, base)
	location := get(live, native)
	path, matched := strings.CutPrefix(location.Header().Get("X-Terraform-Get"), base)
	if location.Code != http.StatusNoContent || !matched {
		t.Fatalf("mint recovery ticket: status %d, header exists %t", location.Code, matched)
	}
	if response := get(live, path); response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), body) {
		t.Fatalf("redeem recovery ticket: status %d", response.Code)
	}
	expired, wrong := trust, trust
	expired.MaxPolicyAge = 30 * time.Minute
	wrong.CheckpointSHA256 = catalog.Digest([]byte("different checkpoint"))
	cases := []struct {
		name  string
		check *catalog.RecoveryTrust
		code  string
	}{
		{"missing trust", nil, "recovery_trust_required"},
		{"wrong checkpoint", &wrong, "recovery_trust_required"},
		{"removed signer", &catalog.RecoveryTrust{Registry: trust.Registry, Scope: trust.Scope, Origin: trust.Origin,
			CheckpointSHA256: trust.CheckpointSHA256, MinimumEpoch: trust.MinimumEpoch,
			MaxPolicyAge: trust.MaxPolicyAge}, "recovery_trust_required"},
		{"lease expired", &expired, "recovery_lease_invalid"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			handler := makeRegistry(tt.check, base)
			for _, target := range []string{"/readyz", "/api/v1/catalog", native, path} {
				response := get(handler, target)
				if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), tt.code) ||
					response.Header().Get("X-Terraform-Get") != "" || bytes.Contains(response.Body.Bytes(), body) {
					t.Errorf("status %d for restricted recovery path under %s", response.Code, tt.name)
				}
			}
		})
	}
}
