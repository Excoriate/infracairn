package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func TestDeliveryStatusProbesTheExactArtifactWithinScope(t *testing.T) {
	dir := t.TempDir()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: "edge", Public: true}, "fixture"); err != nil {
		t.Fatal(err)
	}
	objectDir := filepath.Join(dir, "objects")
	objects, err := blob.OpenStore(t.Context(), blob.Config{Directory: objectDir})
	if err != nil {
		t.Fatal(err)
	}
	archive := []byte("verified artifact fixture")
	digest := catalog.Digest(archive)
	if err := objects.Put(t.Context(), digest, bytes.NewReader(archive), int64(len(archive))); err != nil {
		t.Fatal(err)
	}
	manifest := catalog.Manifest{Address: catalog.Address{Kind: catalog.Module, Namespace: "edge", Name: "gateway", System: "test"},
		Version: "1.0.0", Archive: &catalog.Artifact{Filename: "gateway.zip", SHA256: digest, Size: int64(len(archive))}}
	staged, _, err := db.Stage(t.Context(), manifest, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("x", 43)
	grants, err := access.NewDirectory([]access.Grant{{ID: "publisher", Actor: "fixture publisher", TokenHash: access.HashToken(token),
		Roles: []access.Role{access.Publisher}, Namespaces: []string{"edge"}}})
	if err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://registry.example.test"
	app, err := New(Config{BaseURL: base, DB: db, Blobs: objects, Auth: grants, Seal: seal})
	if err != nil {
		t.Fatal(err)
	}
	probe := func(credential, suffix string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, base+"/api/v1/releases/"+staged.ID+"/delivery-status"+suffix, nil)
		if credential != "" {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
		app.ServeHTTP(w, r)
		return w
	}
	if got := probe("", ""); got.Code != http.StatusNotFound {
		t.Fatal("anonymous client could trigger an exact artifact probe")
	}
	got := probe(token, "")
	var receipt struct {
		ReleaseID string             `json:"release_id"`
		Artifacts []catalog.Artifact `json:"artifacts"`
	}
	if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &receipt) != nil ||
		receipt.ReleaseID != staged.ID || len(receipt.Artifacts) != 1 || receipt.Artifacts[0].SHA256 != digest {
		t.Fatal("verified artifact receipt did not name the exact staged bytes")
	}
	if got := probe(token, "?os=linux&arch=amd64"); got.Code != http.StatusBadRequest {
		t.Fatal("module accepted a provider platform")
	}
	if err := os.Remove(filepath.Join(objectDir, "sha256", digest[:2], digest)); err != nil {
		t.Fatal(err)
	}
	if got := probe(token, ""); got.Code != http.StatusServiceUnavailable || !strings.Contains(got.Body.String(), "release_artifact_unavailable") {
		t.Fatal("successful metadata alone was reported as verified delivery")
	}
}
