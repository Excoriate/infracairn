package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/mirrorsync"
)

func TestMirrorIntentRoutesScopeStatusAndSync(t *testing.T) {
	root := t.TempDir()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(root, "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	objects, err := blob.OpenStore(t.Context(), blob.Config{Directory: filepath.Join(root, "blobs")})
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"fixture", "other"} {
		if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: ns}, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	intent := mirrorsync.Intent{
		ID: "random-1-2-3", Origin: "registry.example.com", Namespace: "fixture", Name: "random",
		Version: "1.2.3", Platforms: []mirrorsync.Target{{OS: "linux", Arch: "amd64"}},
		RegistryEndpoints:  []mirrorsync.Endpoint{{Origin: "https://registry.example.com", PathPrefix: "/v1/providers/"}},
		ArtifactEndpoints:  []mirrorsync.Endpoint{{Origin: "https://assets.example.com", PathPrefix: "/releases/random/"}},
		SignerFingerprints: []string{strings.Repeat("A", 40)}, Suppressed: true,
	}
	foreign := intent
	foreign.ID, foreign.Namespace = "other-1-2-3", "other"
	service, err := mirrorsync.New(mirrorsync.Config{DB: db, Blobs: objects, Intents: []mirrorsync.Intent{intent, foreign}})
	if err != nil {
		t.Fatal(err)
	}
	artifact := func(name string) *catalog.Artifact {
		return &catalog.Artifact{Filename: name, SHA256: catalog.Digest([]byte(name)), Size: 1}
	}
	release, _, err := db.Stage(t.Context(), catalog.Manifest{
		Address: intent.Address(), Version: intent.Version, Protocols: []string{"5.0"},
		Key: &catalog.SigningKey{ID: "test", Fingerprint: "test", Armor: "fixture public-key material"},
		Platforms: []catalog.Platform{{
			OS: "linux", Arch: "amd64", Archive: *artifact("terraform-provider-random_1.2.3_linux_amd64.zip"),
		}},
		Checksums: artifact("sums"), Signature: artifact("signature"),
	}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	const (
		publisher = "owned-test-fixture-publisher-credential"
		approver  = "owned-test-fixture-approver-credential"
	)
	auth, err := access.NewDirectory([]access.Grant{
		{ID: "publisher", Actor: "fixture-publisher", Roles: []access.Role{access.Publisher},
			Namespaces: []string{"fixture"}, TokenHash: access.HashToken(publisher)},
		{ID: "approver", Actor: "fixture-approver", Roles: []access.Role{access.Approver},
			Namespaces: []string{"fixture"}, TokenHash: access.HashToken(approver)},
	})
	if err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(bytes.Repeat([]byte{0x0A}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://cairn.example.com"
	handler, err := New(Config{DB: db, Blobs: objects, Auth: auth, Seal: seal, BaseURL: base, MirrorSync: service})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, token string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, base+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	const list = "/api/v1/mirror-intents"
	statusPath := list + "/" + intent.ID
	response := request(http.MethodGet, list, publisher)
	var listResult struct {
		Intents []mirrorIntentStatus `json:"intents"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listResult); err != nil || response.Code != http.StatusOK ||
		len(listResult.Intents) != 1 || listResult.Intents[0].ID != intent.ID {
		t.Fatalf("publisher did not see its single configured intent: %d %v", response.Code, err)
	}
	status := listResult.Intents[0]
	if status.Release == nil || status.Release.ID != release.ID || status.Release.Digest != release.Digest ||
		status.Release.State != catalog.Candidate || !status.Suppressed ||
		strings.Contains(response.Body.String(), "public-key material") || strings.Contains(response.Body.String(), "assets.example.com") {
		t.Fatalf("intent status differs from the scoped stage record")
	}
	if anonymous := request(http.MethodGet, list, ""); anonymous.Code != http.StatusOK ||
		anonymous.Body.String() != "{\"intents\":[]}\n" {
		t.Fatalf("anonymous intent list disclosed scoped configuration: %d", anonymous.Code)
	}
	if response := request(http.MethodGet, statusPath, approver); response.Code != http.StatusOK {
		t.Fatalf("approver could not inspect an intent they govern: %d", response.Code)
	}
	restricted := request(http.MethodGet, list+"/"+foreign.ID, publisher)
	missing := request(http.MethodGet, list+"/does-not-exist", publisher)
	if restricted.Code != http.StatusNotFound || restricted.Body.String() != missing.Body.String() {
		t.Fatal("foreign intent was distinguishable from an unknown intent")
	}
	for _, tc := range []struct {
		path, token, code string
		status            int
	}{
		{statusPath + "/sync", approver, "not_found", http.StatusNotFound},
		{statusPath + "/sync", publisher, "mirror_sync_suppressed", http.StatusConflict},
		{statusPath + "/sync?url=https://caller.example.com", publisher, "invalid_mirror_sync", http.StatusBadRequest},
	} {
		got := request(http.MethodPost, tc.path, tc.token)
		if got.Code != tc.status || !strings.Contains(got.Body.String(), tc.code) {
			t.Errorf("unexpected sync policy response status %d, want %d", got.Code, tc.status)
		}
	}
}
