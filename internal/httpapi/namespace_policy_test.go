package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func TestNamespacePolicyDelegationDoesNotGrantVisibilityOrPublication(t *testing.T) {
	dir := t.TempDir()
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, ns := range []string{"platform", "restricted"} {
		if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: ns}, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	artifact, err := blob.OpenStore(t.Context(), blob.Config{Directory: filepath.Join(dir, "objects")})
	if err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(bytes.Repeat([]byte{0x71}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("x", 43)
	grants, err := access.NewDirectory([]access.Grant{{ID: "delegated", Actor: "fixture delegate",
		TokenHash: access.HashToken(token), Namespaces: []string{"platform", "absent"},
		Roles: []access.Role{access.NamespaceAdmin}}})
	if err != nil {
		t.Fatal(err)
	}
	const base = "https://registry.example.test"
	app, err := New(Config{BaseURL: base, DB: db, Blobs: artifact, Auth: grants, Seal: seal})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, base+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		app.ServeHTTP(w, r)
		return w
	}
	const policy = "/api/v1/namespaces/platform"
	if got := request("PUT", policy, `{"public":false,"required_profiles":["network"]}`); got.Code != http.StatusOK {
		t.Fatalf("delegated policy write returned %d", got.Code)
	}
	if got := request("GET", policy, ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "network") {
		t.Fatalf("policy readback returned %d", got.Code)
	}
	if got := request("PUT", policy, `{"public":true}`); got.Code != http.StatusForbidden {
		t.Fatalf("visibility change returned %d", got.Code)
	}
	for _, path := range []string{"/api/v1/namespaces/restricted", "/api/v1/namespaces/absent"} {
		if got := request("PUT", path, `{"public":false}`); got.Code != http.StatusNotFound {
			t.Errorf("out-of-scope or absent policy write returned %d", got.Code)
		}
	}
	if got := request("GET", "/api/v1/audit/system", ""); got.Code != http.StatusNotFound {
		t.Fatal("scoped administrator accessed global audit")
	}
	if got := request("GET", policy+"/audit", ""); got.Code != http.StatusOK ||
		!strings.Contains(got.Body.String(), "fixture delegate") {
		t.Fatal("delegated write did not appear in the scoped audit log")
	}
	principal, _ := grants.Resolve(token)
	for _, role := range []access.Role{access.Approver, access.Publisher, access.Reader} {
		if principal.Can(role, "platform") {
			t.Errorf("delegation implicitly granted %s", role)
		}
	}
}
