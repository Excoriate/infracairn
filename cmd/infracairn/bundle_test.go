package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/bundle"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
	"github.com/Excoriate/infracairn/internal/ingest"
)

const recoveryFixtureOrigin = "registry.infracairn.invalid"

type bundleFixture struct {
	dataDir, trustPath, moduleSource, childSource string
}

func TestBundleOperatorRoundTrip(t *testing.T) {
	testBundleRoundTrip(t, "terraform", "1.17.3", "linux_amd64")
}

func testBundleRoundTrip(t *testing.T, engine, engineVersion, target string) bundleFixture {
	t.Helper()
	root := t.TempDir()
	t.Setenv("INFRACAIRN_DATABASE", "sqlite")
	t.Setenv("INFRACAIRN_STORAGE", "filesystem")
	t.Setenv("INFRACAIRN_UPLOAD_DIR", "")
	source, destination := filepath.Join(root, "origin"), filepath.Join(root, "target")
	topCode := `module "policy" {
		source = "` + recoveryFixtureOrigin + `/infra/policy/azurerm"
		version = "2.0.1"
	}
	output "region" {
		value = module.policy.region
	}`
	childCode := `output "region" { value = "us-east-1" }`
	db, err := openBundleDB(t.Context(), source, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: "infra", Public: true}, "source-owner"); err != nil {
		t.Fatal(err)
	}
	top, original := publishModuleFixture(t, db, source, "stack", "1.0.0", topCode)
	child, _ := publishModuleFixture(t, db, source, "policy", "2.0.1", childCode)
	// A later compatible child exists at the source. Accurate exact
	// projection depends on the explicit release selection below.
	later, _ := publishModuleFixture(t, db, source, "policy", "2.2.0", childCode)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	signerPath := filepath.Join(root, "signer.json")
	var public struct {
		ID  string `json:"key_id"`
		Key []byte `json:"public_key"`
	}
	callBundle(t, &public, "keygen", "--key-id", "origin-v1", "--out", signerPath)
	info, err := os.Stat(signerPath)
	if err != nil || info.Mode().Perm() != 0o600 || len(public.Key) != 32 || public.ID != "origin-v1" {
		t.Fatalf("incorrect signing key setup: info=%v public=%v err=%v", info, public.ID, err)
	}

	setFile := filepath.Join(root, "install-set.json")
	writeFixtureJSON(t, setFile, bundle.InstallSet{Engine: engine, EngineVersion: engineVersion,
		Targets: []string{target}, RootModules: []string{top.ID}})
	archive := filepath.Join(root, "snapshot.tar")
	exportArgs := []string{"export", "--out", archive, "--signer", signerPath,
		"--registry", "main", "--scope", "restricted", "--origin", recoveryFixtureOrigin, "--epoch", "19",
		"--namespace", "infra", "--release", top.ID, "--release", child.ID, "--install-set", setFile, "--data-dir", source}
	var issued bundleResult
	callBundle(t, &issued, exportArgs...)
	if len(issued.ReleaseIDs) != 2 || issued.InstallSet == nil || issued.Epoch != 19 || issued.Sealed {
		t.Fatalf("export selected incorrect inventory: %+v", issued)
	}
	// The fixture simulates an operator obtaining and pinning the authenticated
	// checkpoint through a separate policy channel using this trusted public key.
	trustPath := filepath.Join(root, "independent-control.json")
	writeFixtureJSON(t, trustPath, bundleTrustConfig{
		Registry: "main", Scope: "restricted", Origin: recoveryFixtureOrigin, CheckpointSHA256: issued.CheckpointSHA256,
		MinimumEpoch: 19, Keys: map[string][]byte{public.ID: public.Key},
	})
	var verified bundleResult
	callBundle(t, &verified, "verify", "--in", archive, "--trust", trustPath)
	if verified.SnapshotSHA256 != issued.SnapshotSHA256 {
		t.Fatalf("verification receipt differs: %+v vs %+v", verified, issued)
	}
	var imported bundleResult
	importArgs := []string{"import", "--in", archive, "--trust", trustPath, "--data-dir", destination}
	callBundle(t, &imported, importArgs...)
	if !imported.Applied || !imported.Sealed || imported.SnapshotSHA256 != verified.SnapshotSHA256 ||
		imported.SignerKeyID != public.ID || imported.SignerKeySHA256 != catalog.Digest(public.Key) {
		t.Fatalf("unexpected recovery receipt: %+v", imported)
	}
	callBundle(t, &imported, importArgs...)
	if imported.Applied {
		t.Fatalf("exact retry wrote another activation: %+v", imported)
	}
	var status catalog.RecoveryState
	callBundle(t, &status, "status", "--trust", trustPath, "--data-dir", destination)
	if status.Epoch != 19 || !status.Sealed || !status.InstallSet || status.SnapshotSHA256 != verified.SnapshotSHA256 ||
		status.SignerKeyID != imported.SignerKeyID || status.SignerKeySHA256 != imported.SignerKeySHA256 {
		t.Fatalf("persistent status differs: %+v", status)
	}

	restored, err := openBundleDB(t.Context(), destination, false)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err := restored.AtVersion(t.Context(), child.Manifest.Address, later.Manifest.Version); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("unselected source version was imported: %v", err)
	}
	if got, err := restored.AtVersion(t.Context(), top.Manifest.Address, top.Manifest.Version); err != nil || got.Digest != top.Digest {
		t.Fatalf("restored archive identity differs: %+v %v", got, err)
	}
	objects, err := openBundleStorage(t.Context(), destination)
	if err != nil {
		t.Fatal(err)
	}
	r, err := objects.Open(t.Context(), top.Manifest.Archive.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if closeErr := errors.Join(err, r.Close()); closeErr != nil || !bytes.Equal(data, original) {
		t.Fatalf("restored native bytes differ: %v", closeErr)
	}
	assertBundleProblem(t, cli.ExitConflict, "bundle_conflict", exportArgs...)
	if err := os.Rename(source, filepath.Join(root, "origin-offline")); err != nil {
		t.Fatal(err)
	}
	return bundleFixture{dataDir: destination, trustPath: trustPath, moduleSource: topCode, childSource: childCode}
}

// Run in a Linux network namespace with no external interfaces, port 443
// available on loopback, and an /etc/hosts entry mapping
// registry.infracairn.invalid to 127.0.0.1. Supply pinned clients on PATH and
// set INFRACAIRN_COLD_RESTORE_BINARY to the freshly built registry executable.
func TestBundleColdRestoreClients(t *testing.T) {
	binary := os.Getenv("INFRACAIRN_COLD_RESTORE_BINARY")
	if binary == "" {
		t.Skip("requires a loopback-only Linux fixture and the built registry")
	}
	if runtime.GOOS != "linux" || !filepath.IsAbs(binary) {
		t.Fatal("cold restore requires Linux and an absolute binary path")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("cold restore fixture requires an isolated network namespace")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(t.Context(), recoveryFixtureOrigin)
	if err != nil || len(addresses) != 1 || addresses[0].IP.String() != "127.0.0.1" {
		t.Fatal("fixture DNS must map the retained registry origin to loopback")
	}
	for _, spec := range []struct{ name, engine string }{{"terraform", "terraform"}, {"tofu", "opentofu"}} {
		t.Run(spec.name, func(t *testing.T) {
			tool, err := exec.LookPath(spec.name)
			if err != nil {
				t.Fatal(err)
			}
			work := t.TempDir()
			home := filepath.Join(work, "home")
			if err := os.Mkdir(home, 0o700); err != nil {
				t.Fatal(err)
			}
			cert, key, roots := bundleTLSFixture(t, work)
			configPath := filepath.Join(home, "settings.tfrc")
			if err := os.WriteFile(configPath, []byte("disable_checkpoint = true\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			clientEnv := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "CHECKPOINT_DISABLE=1",
				"TF_IN_AUTOMATION=1", "SSL_CERT_FILE=" + cert, "TF_CLI_CONFIG_FILE=" + configPath}
			runClient := func(args ...string) []byte {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				run := exec.CommandContext(ctx, tool, args...)
				run.Env, run.Dir = clientEnv, work
				out, err := run.CombinedOutput()
				if err != nil {
					t.Fatalf("%s %s failed against the restored registry: %v", spec.name, args[0], err)
				}
				return out
			}
			var version struct {
				Version string `json:"terraform_version"`
				Target  string `json:"platform"`
			}
			if err := json.Unmarshal(runClient("version", "-json"), &version); err != nil || version.Version == "" || version.Target == "" {
				t.Fatalf("cannot determine exact stock client version: %v", err)
			}
			fixture := testBundleRoundTrip(t, spec.engine, version.Version, version.Target)
			stop := startBundleFixtureServer(t, binary, fixture, cert, key, roots)
			defer stop()
			main := `module "stack" {
  source = "` + recoveryFixtureOrigin + `/infra/stack/azurerm"
  version = "1.0.0"
}
output "region" { value = module.stack.region }
`
			if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(main), 0o600); err != nil {
				t.Fatal(err)
			}
			runClient("init", "-backend=false", "-input=false", "-no-color")
			runClient("validate", "-no-color")
			var record struct {
				Modules []struct{ Key, Version, Dir string }
			}
			inventory, err := os.ReadFile(filepath.Join(work, ".terraform", "modules", "modules.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(inventory, &record); err != nil {
				t.Fatal(err)
			}
			expected := map[string]struct{ version, source string }{
				"stack":        {"1.0.0", fixture.moduleSource},
				"stack.policy": {"2.0.1", fixture.childSource},
			}
			for _, m := range record.Modules {
				if m.Key == "" {
					continue
				}
				want, ok := expected[m.Key]
				if !ok || m.Version != want.version || !filepath.IsLocal(m.Dir) {
					t.Errorf("unexpected installed module record: %+v", m)
					continue
				}
				actual, err := os.ReadFile(filepath.Join(work, m.Dir, "main.tf"))
				if err != nil || string(actual) != want.source {
					t.Errorf("installed bytes differ for %s: %v", m.Key, err)
				}
				delete(expected, m.Key)
			}
			if len(expected) != 0 {
				t.Fatalf("missing %d exact dependent modules on cold install", len(expected))
			}
			t.Logf("%s %s restored the root and exact nested package on %s using the retained HTTPS origin", spec.name, version.Version, version.Target)
		})
	}
}

func bundleTLSFixture(t *testing.T, work string) (string, string, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{recoveryFixtureOrigin},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, spec, spec, public, private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("test trust root is invalid")
	}
	certPath, keyPath := filepath.Join(work, "registry.crt"), filepath.Join(work, "registry.key")
	for path, data := range map[string][]byte{certPath: certPEM, keyPath: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, pool
}

func startBundleFixtureServer(t *testing.T, binary string, fixture bundleFixture, cert, key string, roots *x509.CertPool) func() {
	t.Helper()
	ticketPath := filepath.Join(t.TempDir(), "ticket-key")
	ticketKey := make([]byte, 32)
	if _, err := rand.Read(ticketKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ticketPath, []byte(base64.RawURLEncoding.EncodeToString(ticketKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), binary, "serve", "--listen", "127.0.0.1:443", "--public-url", "https://"+recoveryFixtureOrigin)
	command.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"),
		"INFRACAIRN_DATABASE=sqlite", "INFRACAIRN_STORAGE=filesystem", "INFRACAIRN_DATA_DIR=" + fixture.dataDir,
		"INFRACAIRN_TLS_CERT_FILE=" + cert, "INFRACAIRN_TLS_KEY_FILE=" + key,
		"INFRACAIRN_TICKET_KEY_FILE=" + ticketPath, "INFRACAIRN_RECOVERY_TRUST_FILE=" + fixture.trustPath}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	httpClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	defer httpClient.CloseIdleConnections()
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		response, err := httpClient.Get("https://" + recoveryFixtureOrigin + "/readyz")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return func() {
					_ = command.Process.Signal(os.Interrupt)
					if err := command.Wait(); err != nil {
						t.Errorf("restored registry failed shutdown: %v", err)
					}
				}
			}
			t.Fatalf("restored registry readiness returned %d", response.StatusCode)
		}
	}
	t.Fatal("restored server did not start with the retained origin and independent checkpoint")
	return nil
}

func TestBundlePrivateFileAndMissingControl(t *testing.T) {
	tmp := t.TempDir()
	signer := filepath.Join(tmp, "private-key")
	var public json.RawMessage
	callBundle(t, &public, "keygen", "--key-id", "origin", "--out", signer)
	secrets, err := os.ReadFile(signer)
	if err != nil {
		t.Fatal(err)
	}
	var content bundleSigningKey
	if err := json.Unmarshal(secrets, &content); err != nil || len(content.Private) != 64 {
		t.Fatal("generated private key is invalid")
	}
	if strings.Contains(string(public), "private_key") {
		t.Fatal("public key receipt revealed the private key field")
	}
	assertBundleProblem(t, cli.ExitConflict, "bundle_conflict", "keygen", "--key-id", "new", "--out", signer)
	if err := os.Chmod(signer, 0o640); err != nil {
		t.Fatal(err)
	}
	_, err = loadBundleSigner(signer)
	var problem *bundleFailure
	if !errors.As(err, &problem) || problem.code != "private_key_permissions" {
		t.Fatalf("read a signing key without private permissions: %v", err)
	}
	assertBundleProblem(t, cli.ExitUsage, "invalid_input", "import", "--in", filepath.Join(tmp, "bundle.tar"))
}

func publishModuleFixture(t *testing.T, db *catalog.DB, root, name, releaseVersion, code string) (catalog.Release, []byte) {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	f, err := zw.Create("main.tf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, code); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(t.TempDir(), "module.zip")
	if err := os.WriteFile(in, archive.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	object := catalog.Artifact{Filename: "module.zip", SHA256: catalog.Digest(archive.Bytes()), Size: int64(archive.Len())}
	manifest := catalog.Manifest{
		Address: catalog.Address{Kind: catalog.Module, Namespace: "infra", Name: name, System: "azurerm"},
		Version: releaseVersion, Archive: &object,
	}
	store, err := openBundleStorage(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err = ingest.Prepare(t.Context(), manifest, map[string]ingest.Input{object.Filename: {Path: in, Size: object.Size}}, store)
	if err != nil {
		t.Fatal(err)
	}
	staged, _, err := db.Stage(t.Context(), manifest, "publisher")
	if err != nil {
		t.Fatal(err)
	}
	r, err := db.Promote(t.Context(), staged.ID, "approver", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	return r, bytes.Clone(archive.Bytes())
}

func writeFixtureJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func callBundle(t *testing.T, result any, args ...string) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	if status := runBundle(t.Context(), args, &out, &diagnostics); status != cli.ExitOK || diagnostics.Len() != 0 {
		t.Fatalf("%s returned %d: %s", args[0], status, diagnostics.String())
	}
	if err := json.Unmarshal(out.Bytes(), result); err != nil {
		t.Fatalf("%s did not give one JSON result: %v", args[0], err)
	}
}

func assertBundleProblem(t *testing.T, exit int, code string, args ...string) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	if status := runBundle(t.Context(), args, &out, &diagnostics); status != exit || out.Len() != 0 {
		t.Fatalf("%s returned %d, want %d: %s", args[0], status, exit, diagnostics.String())
	}
	var problem map[string]string
	if err := json.Unmarshal(diagnostics.Bytes(), &problem); err != nil || problem["code"] != code {
		t.Fatalf("unexpected %s error: %v %v", args[0], problem, err)
	}
}
