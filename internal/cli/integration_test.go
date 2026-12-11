package cli_test

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
	"github.com/Excoriate/infracairn/internal/httpapi"
)

func TestRealRegistryDeveloperWorkflow(t *testing.T) {
	root := t.TempDir()
	ctx := t.Context()
	db, err := catalog.Open(ctx, "sqlite", filepath.Join(root, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	storage, err := blob.OpenStore(ctx, blob.Config{Directory: filepath.Join(root, "artifacts")})
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	seal, err := access.NewSeal(key[:])
	if err != nil {
		t.Fatal(err)
	}

	admin := randomCredential(t)
	reader := randomCredential(t)
	auth, err := access.NewDirectory([]access.Grant{
		{ID: "operator", Actor: "operator", TokenHash: access.HashToken(admin), Roles: []access.Role{access.Admin}},
		{ID: "workload", Actor: "consumer", TokenHash: access.HashToken(reader), Roles: []access.Role{access.Reader}, Namespaces: []string{"platform"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	base := "http://" + server.Listener.Addr().String()
	server.Config.Handler, err = httpapi.New(httpapi.Config{
		DB: db, Blobs: storage, Auth: auth, Seal: seal, BaseURL: base, AllowLocalHTTP: true,
		Storage: "filesystem", UploadDir: root,
	})
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()

	run := func(t *testing.T, credential string, want int, args ...string) map[string]any {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := cli.Run(ctx, append([]string{"--allow-http-loopback", "--url", base}, args...), &stdout, &stderr,
			func(key string) string {
				if key == "INFRACAIRN_TOKEN" {
					return credential
				}
				return ""
			})
		if code != want {
			t.Fatalf("%s exit=%d, want %d, diagnostic=%s", args[0], code, want, stderr.String())
		}
		if want == cli.ExitOK && stderr.Len() != 0 || want != cli.ExitOK && stdout.Len() != 0 {
			t.Fatalf("%s wrote to the wrong output stream", args[0])
		}
		payload := stdout.Bytes()
		if want != cli.ExitOK {
			payload = stderr.Bytes()
		}
		var result map[string]any
		if err := json.Unmarshal(payload, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}

	namespace := filepath.Join(root, "namespace.json")
	if err := os.WriteFile(namespace, []byte(`{"public":false,"required_profiles":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	run(t, admin, cli.ExitOK, "namespace", "configure", "--file", namespace, "platform")
	run(t, admin, cli.ExitOK, "status")

	firstManifest := moduleFixture(t, root, "1.0.0", "variable \"subnet\" {\n  type = string\n  default = \"public\"\n}\n")
	first := run(t, admin, cli.ExitOK, "publish", "--manifest", firstManifest)
	before := first["id"].(string)
	if first["state"] != "candidate" {
		t.Fatal("publish must stage an invisible candidate")
	}
	replay := run(t, admin, cli.ExitOK, "publish", "--manifest", firstManifest)
	if first["id"] != replay["id"] || first["manifest_sha256"] != replay["manifest_sha256"] {
		t.Fatal("exact retry changed release identity")
	}
	run(t, reader, cli.ExitNotFound, "show", before)
	run(t, admin, cli.ExitOK, "promote", "--reason", "fixture preflight passed", before)
	run(t, reader, cli.ExitOK, "show", before)
	run(t, "", cli.ExitNotFound, "show", before)
	privateCatalog := run(t, reader, cli.ExitOK, "search", "network")
	anonymousCatalog := run(t, "", cli.ExitOK, "search", "network")
	if len(privateCatalog["packages"].([]any)) != 1 || len(anonymousCatalog["packages"].([]any)) != 0 {
		t.Fatal("scope did not change search visibility")
	}

	secondManifest := moduleFixture(t, root, "2.0.0", "variable \"subnet\" {\n  type = string\n}\n")
	second := run(t, admin, cli.ExitOK, "publish", "--manifest", secondManifest)
	after := second["id"].(string)
	run(t, admin, cli.ExitOK, "promote", "--reason", "fixture checks passed", after)
	versionList := run(t, reader, cli.ExitOK, "versions", "--kind", "module", "--namespace", "platform", "--name", "network", "--system", "aws")
	if len(versionList["releases"].([]any)) != 2 {
		t.Fatal("visible history did not include both active releases")
	}
	diff := run(t, reader, cli.ExitOK, "compare", before, after)
	found := false
	for _, v := range diff["changes"].([]any) {
		change := v.(map[string]any)
		subject, _ := change["subject"].(string)
		found = found || strings.Contains(subject, "subnet")
	}
	if !found {
		t.Fatal("comparison omitted the changed subnet interface")
	}
	run(t, admin, cli.ExitOK, "revoke", "--reason", "fixture withdrawal", after)
	run(t, reader, cli.ExitNotFound, "show", after)
	audit := run(t, admin, cli.ExitOK, "audit", "platform")
	if len(audit["events"].([]any)) < 6 {
		t.Fatal("namespace audit omitted a committed mutation")
	}
}

func randomCredential(t *testing.T) string {
	t.Helper()
	var source [32]byte
	if _, err := rand.Read(source[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(source[:])
}

func moduleFixture(t *testing.T, root, version, config string) string {
	t.Helper()
	dir := filepath.Join(root, version)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	pack := zip.NewWriter(&archive)
	entry, err := pack.Create("main.tf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(entry, config); err != nil {
		t.Fatal(err)
	}
	if err := pack.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "network.zip"), archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(map[string]any{
		"kind": "module", "namespace": "platform", "name": "network", "system": "aws", "version": version,
		"archive": map[string]string{"filename": "network.zip"},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
