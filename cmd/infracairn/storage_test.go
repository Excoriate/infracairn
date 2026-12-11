package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
	"github.com/Excoriate/infracairn/internal/httpapi"
	"github.com/Excoriate/infracairn/internal/migrate"
)

func TestStorageCLIAndServingCutover(t *testing.T) {
	ctx := t.Context()
	work := t.TempDir()
	data := filepath.Join(work, "registry")
	sourceObjects, targetObjects := filepath.Join(work, "source"), filepath.Join(work, "target")
	t.Setenv("INFRACAIRN_DATABASE", "sqlite")
	t.Setenv("INFRACAIRN_STORAGE", "filesystem")
	t.Setenv("INFRACAIRN_DATA_DIR", data)
	t.Setenv("INFRACAIRN_OBJECT_DIR", sourceObjects)
	t.Setenv("INFRACAIRN_UPLOAD_DIR", "")
	t.Setenv("INFRACAIRN_AZURE_CONNECTION_STRING", "")
	t.Setenv("INFRACAIRN_AZURE_CONNECTION_STRING_FILE", "")
	sourceConfig, targetConfig := filepath.Join(work, "source.json"), filepath.Join(work, "target.json")
	writeFixtureJSON(t, sourceConfig, storageFile{Backend: "filesystem", Directory: sourceObjects})
	writeFixtureJSON(t, targetConfig, storageFile{Backend: "filesystem", Directory: targetObjects})
	endpoints := []string{"--source", sourceConfig, "--destination", targetConfig}
	db, err := openBundleDB(ctx, data, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.ConfigureNamespace(ctx, catalog.Namespace{Name: "infra", Public: true}, "fixture-operator"); err != nil {
		t.Fatal(err)
	}
	published, archive := publishModuleFixture(t, db, data, "network", "1.0.0", `output "region" { value = "us-east-1" }`)
	source, err := openBundleStorage(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, err := blob.LocationID(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.BindMigrationStore(ctx, sourceID); err != nil {
		t.Fatal(err)
	}
	probe := catalog.Digest([]byte(storageProbeContent))
	if err := source.Put(ctx, probe, strings.NewReader(storageProbeContent), int64(len(storageProbeContent))); err != nil {
		t.Fatal(err)
	}
	const operatorToken = "local test credential used only by the recorder"
	grants, err := access.NewDirectory([]access.Grant{{ID: "operator", Actor: "operator", TokenHash: catalog.Digest([]byte(operatorToken)), Roles: []access.Role{access.Admin}}})
	if err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(bytes.Repeat([]byte{0x2a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://registry.infracairn.invalid"
	handler := func(store blob.Store, storageID string) http.Handler {
		t.Helper()
		mux, err := httpapi.New(httpapi.Config{DB: db, Blobs: store, Auth: grants, Seal: seal, BaseURL: origin, StorageID: storageID, ProbeDigest: probe})
		if err != nil {
			t.Fatal(err)
		}
		return mux
	}
	request := func(server http.Handler, method, uri, body string, status int, problem string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, origin+uri, strings.NewReader(body))
		if method != "GET" {
			r.Header.Set("Authorization", "Bearer "+operatorToken)
			r.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		server.ServeHTTP(res, r)
		if res.Code != status || problem != "" && !strings.Contains(res.Body.String(), `"code":"`+problem+`"`) {
			t.Fatalf("HTTP %s returned %d, want %d with problem %q", method, res.Code, status, problem)
		}
		return res
	}
	oldServer := handler(source, sourceID)
	request(oldServer, "GET", "/readyz", "", 200, "")
	moduleVersion := "/v1/modules/infra/network/azurerm/" + published.Manifest.Version + "/download"
	header := request(oldServer, "GET", moduleVersion, "", 204, "").Header().Get("X-Terraform-Get")
	download, err := url.Parse(header)
	if err != nil || download.Host != "registry.infracairn.invalid" || !strings.HasPrefix(download.Path, "/downloads/") {
		t.Fatal("original registry did not issue a download capability at its canonical origin")
	}

	previewPath := filepath.Join(work, "preview.json")
	preview := callStorage(t, "plan", endpoints...)
	if err := os.WriteFile(previewPath, preview, 0o600); err != nil {
		t.Fatal(err)
	}
	request(oldServer, "PUT", "/api/v1/namespaces/changed-since-preview", `{}`, 200, "")
	var frozen catalog.MigrationState
	decodeStorage(t, callStorage(t, "freeze", endpoints...), &frozen)
	if frozen.FenceID == "" || frozen.ActiveStoreID != sourceID {
		t.Fatalf("wrong initial fence: %+v", frozen)
	}
	request(oldServer, "GET", moduleVersion, "", 204, "")
	request(oldServer, "PUT", "/api/v1/namespaces/infra", `{}`, 409, "storage_publish_frozen")
	assertStorageProblem(t, cli.ExitConflict, "storage_inventory_changed", "cutover",
		append(endpoints, "--plan", previewPath, "--fence", frozen.FenceID)...)
	finalPath := filepath.Join(work, "final.json")
	if err := os.WriteFile(finalPath, callStorage(t, "plan", endpoints...), 0o600); err != nil {
		t.Fatal(err)
	}
	finalArgs := append(endpoints, "--plan", finalPath, "--fence", frozen.FenceID)
	assertStorageProblem(t, cli.ExitUnavailable, "storage_unavailable", "cutover", finalArgs...)
	var copied migrate.Report
	decodeStorage(t, callStorage(t, "copy", append(endpoints, "--plan", finalPath)...), &copied)
	if copied.Copied != 2 || copied.Verified != 2 {
		t.Fatalf("archive and readiness sentinel were not both copied: %+v", copied)
	}
	var active catalog.MigrationState
	decodeStorage(t, callStorage(t, "cutover", finalArgs...), &active)
	if active.ActiveStoreID != frozen.DestinationStoreID || active.FenceID != frozen.FenceID {
		t.Fatalf("wrong destination cutover state: %+v", active)
	}
	request(oldServer, "GET", "/readyz", "", 503, "storage_target_changed")
	request(oldServer, "GET", download.RequestURI(), "", 503, "storage_target_changed")
	t.Setenv("INFRACAIRN_OBJECT_DIR", targetObjects)
	target, err := openBundleStorage(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	targetID, err := blob.LocationID(target)
	if err != nil || targetID != active.ActiveStoreID {
		t.Fatalf("runtime disagreed with the cutover's actual backend: %v", err)
	}
	newServer := handler(target, targetID)
	request(newServer, "GET", "/readyz", "", 200, "")
	transferred := request(newServer, "GET", download.RequestURI(), "", 200, "")
	if !bytes.Equal(transferred.Body.Bytes(), archive) {
		t.Fatal("destination did not serve the original bytes with the pre-cutover capability")
	}
	request(newServer, "PUT", "/api/v1/namespaces/infra", `{}`, 409, "storage_publish_frozen")
	assertStorageProblem(t, cli.ExitConflict, "storage_fence_conflict", "thaw", "--active", sourceConfig, "--fence", frozen.FenceID)
	var rolledBack catalog.MigrationState
	decodeStorage(t, callStorage(t, "rollback", finalArgs...), &rolledBack)
	if rolledBack != frozen {
		t.Fatalf("rollback did not restore the checked source under the same fence: %+v", rolledBack)
	}
	request(oldServer, "GET", download.RequestURI(), "", 200, "")
	request(newServer, "GET", download.RequestURI(), "", 503, "storage_target_changed")
	callStorage(t, "cutover", finalArgs...)
	callStorage(t, "thaw", "--active", targetConfig, "--fence", frozen.FenceID)
	request(newServer, "PUT", "/api/v1/namespaces/infra", `{"public":true}`, 200, "")
	assertStorageProblem(t, cli.ExitConflict, "storage_fence_conflict", "rollback", finalArgs...)
}

func callStorage(t *testing.T, operation string, args ...string) []byte {
	t.Helper()
	var output, diagnostics bytes.Buffer
	if code := runStorage(t.Context(), append([]string{operation}, args...), &output, &diagnostics); code != cli.ExitOK || diagnostics.Len() != 0 {
		t.Fatalf("storage %s returned %d: %s", operation, code, diagnostics.String())
	}
	return output.Bytes()
}

func decodeStorage(t *testing.T, data []byte, target any) {
	t.Helper()
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatalf("storage returned an invalid JSON result: %v", err)
	}
}

func assertStorageProblem(t *testing.T, exit int, problem, operation string, args ...string) {
	t.Helper()
	var output, diagnostics bytes.Buffer
	if code := runStorage(t.Context(), append([]string{operation}, args...), &output, &diagnostics); code != exit || output.Len() != 0 {
		t.Fatalf("storage %s returned %d, want %d: %s", operation, code, exit, diagnostics.String())
	}
	var result map[string]string
	decodeStorage(t, diagnostics.Bytes(), &result)
	if result["code"] != problem {
		t.Fatalf("storage %s returned %q, want %q", operation, result["code"], problem)
	}
}
