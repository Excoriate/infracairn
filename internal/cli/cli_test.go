package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

const fixtureToken = "ic_test_credential_01-9FAaB"

var sampleID = strings.Repeat("a", 64)
var sampleDigest = strings.Repeat("b", 64)

func runCLI(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(t.Context(), args, &stdout, &stderr, func(key string) string { return env[key] })
	return code, stdout.String(), stderr.String()
}

func runServer(t *testing.T, target string, args ...string) (int, string, string) {
	t.Helper()
	return runCLI(t, map[string]string{"INFRACAIRN_URL": target, "INFRACAIRN_TOKEN": fixtureToken},
		append([]string{"--allow-http-loopback"}, args...)...)
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func showFixture(id, state string, manifest map[string]any) map[string]any {
	return map[string]any{"id": id, "manifest_sha256": sampleDigest, "state": state, "manifest": manifest}
}

func mustLocalWrite(t *testing.T, path string, body []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, body, mode); err != nil {
		t.Fatal(err)
	}
}

func TestHelpAndVersionAreOffline(t *testing.T) {
	for _, invocation := range [][]string{{}, {"help"}, {"--help"}, {"publish", "--help"}, {"version"}} {
		code, stdout, stderr := runCLI(t, nil, invocation...)
		if code != ExitOK || stderr != "" || stdout == "" {
			t.Fatalf("run %v = %d, %q, %q", invocation, code, stdout, stderr)
		}
		if len(invocation) == 1 && invocation[0] == "version" && stdout != "{\"version\":\""+Version+"\"}\n" {
			t.Fatalf("version contract output = %q", stdout)
		}
	}
}

func TestReadRoutesAreMachineReadable(t *testing.T) {
	for _, tc := range []struct {
		name, path, query, response, stdout string
		args                                []string
	}{
		{"search", "/api/v1/catalog", "q=network%2Bvpc+%2F+private",
			`{ "packages": [] }`, "{\"packages\":[]}\n", []string{"search", "network+vpc / private"}},
		{"versions", "/api/v1/releases", "kind=mirror&name=aws&namespace=hashicorp&origin=registry.terraform.io",
			`{"releases":[]}`, "{\"releases\":[]}\n",
			[]string{"versions", "--kind", "mirror", "--namespace", "hashicorp", "--name", "aws", "--origin", "registry.terraform.io"}},
		{"compare", "/api/v1/compare", "after=" + sampleDigest + "&before=" + sampleID,
			`{"changes":[]}`, "{\"changes\":[]}\n", []string{"compare", sampleID, sampleDigest}},
		{"identity", "/api/v1/whoami", "", `{"roles":[],"actor":"team-runner"}`,
			"{\"actor\":\"team-runner\",\"roles\":[]}\n", []string{"whoami"}},
		{"audit", "/api/v1/namespaces/acme/audit", "", `{"events":[]}`,
			"{\"events\":[]}\n", []string{"audit", "acme"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != tc.path || r.URL.RawQuery != tc.query {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+fixtureToken {
					t.Error("authorization header differs from the provided token")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.response)
			}))
			defer server.Close()
			code, stdout, stderr := runServer(t, server.URL, tc.args...)
			if code != ExitOK || stdout != tc.stdout || stderr != "" {
				t.Fatalf("result = %d, %q, %q", code, stdout, stderr)
			}
		})
	}
}

func TestTransportRefusesUndeclaredCredentialDestinations(t *testing.T) {
	var followed atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer redirectTarget.Close()
	var reached atomic.Int32
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
	}))
	defer registry.Close()

	env := map[string]string{"INFRACAIRN_TOKEN": fixtureToken, "INFRACAIRN_URL": registry.URL}
	if code, _, _ := runCLI(t, env, "search"); code != ExitUsage || reached.Load() != 0 {
		t.Fatalf("nonconsensual HTTP was not refused, exit=%d, requests=%d", code, reached.Load())
	}
	if code, _, stderr := runServer(t, registry.URL, "search"); code != ExitRemote ||
		!strings.Contains(stderr, "unexpected_redirect") || followed.Load() != 0 {
		t.Fatalf("redirect not refused: %d / %s / forwarded=%d", code, stderr, followed.Load())
	}
	for _, origin := range []string{
		"http://localhost:8361", "http://192.0.2.6", "https://example.test/hidden",
		"https://username:secret@example.test", "https://example.test?q=1", "https://example.test/#dispatch",
	} {
		if code, _, stderr := runCLI(t, env, "--allow-http-loopback", "--url", origin, "search"); code != ExitUsage ||
			strings.Contains(stderr, "username:secret") {
			t.Fatalf("unsafe base URL was not refused without exposing its credentials: %s %d", origin, code)
		}
	}
}

func TestTokensNeverAppearInRemoteFailureOrReflectedResponse(t *testing.T) {
	for _, status := range []int{200, 401, 403, 404, 409, 422, 429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				jsonResponse(w, status, map[string]any{"packages": []any{fixtureToken}, "message": fixtureToken})
			}))
			defer server.Close()
			code, stdout, stderr := runServer(t, server.URL, "search")
			exit := map[int]int{200: ExitRemote, 401: ExitAccess, 403: ExitAccess, 404: ExitNotFound, 409: ExitConflict,
				422: ExitRejected, 429: ExitUnavailable, 503: ExitUnavailable}[status]
			var got failure
			if code != exit || stdout != "" || strings.Contains(stderr, fixtureToken) || json.Unmarshal([]byte(stderr), &got) != nil {
				t.Fatalf("result = %d, %q, %q", code, stdout, stderr)
			}
		})
	}
}

func TestMalformedMachineResponseCannotSucceed(t *testing.T) {
	for _, body := range []string{`null`, `{}`, `{"packages":null}`, `{"packages":[]}{ "packages":[] }`,
		`{"packages":[], "packages":[]}`, `{"packages":[}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()
			code, stdout, stderr := runServer(t, server.URL, "search")
			if code != ExitRemote || stdout != "" || !strings.Contains(stderr, "invalid_response") {
				t.Fatalf("result = %d, %q, %q", code, stdout, stderr)
			}
		})
	}
}

func TestPrivateTokenFileTakesPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential")
	mustLocalWrite(t, path, []byte(fixtureToken+"\r\n"), 0o600)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer "+fixtureToken {
			t.Error("the request did not use the token file")
		}
		jsonResponse(w, http.StatusOK, map[string]any{"packages": []string{}})
	}))
	defer server.Close()

	env := map[string]string{"INFRACAIRN_TOKEN": "unused-env-token"}
	args := []string{"--url", server.URL, "--allow-http-loopback", "--token-file", path, "search"}
	if code, _, stderr := runCLI(t, env, args...); code != ExitOK || stderr != "" || calls.Load() != 1 {
		t.Fatalf("private file did not work, exit=%d and stderr=%q", code, stderr)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runCLI(t, env, args...); code != ExitUsage || calls.Load() != 1 {
			t.Fatalf("public permissions were not refused, exit=%d", code)
		}
	}
}

func TestEvidenceAndLifecycleUseScopedReleaseRoutes(t *testing.T) {
	evidence := filepath.Join(t.TempDir(), "evidence.json")
	body := `{"candidate_sha256":"` + sampleDigest + `","run_id":"build-98"}`
	mustLocalWrite(t, evidence, []byte(body), 0o600)
	for _, tc := range []struct {
		verb, reason, state string
		args                []string
	}{
		{"promote", "consumer checks passed", "active", []string{"promote", "--reason", "consumer checks passed", sampleID}},
		{"revoke", "withdrawn", "revoked", []string{"revoke", "--reason", "withdrawn", sampleID}},
		{"deprecate", "", "active", []string{"deprecate", "--clear", sampleID}},
		{"evidence", "", "candidate", []string{"evidence", "submit", "--file", evidence, sampleID}},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/api/v1/releases/"+sampleID+"/"+tc.verb {
					t.Errorf("unexpected mutation %s %s", r.Method, r.URL.Path)
				}
				var fields map[string]any
				if err := json.NewDecoder(r.Body).Decode(&fields); err != nil {
					t.Error(err)
				}
				if tc.verb == "evidence" {
					if fields["candidate_sha256"] != sampleDigest || fields["run_id"] != "build-98" {
						t.Errorf("unexpected evidence payload: %v", fields)
					}
					jsonResponse(w, http.StatusOK, map[string]bool{"recorded": false})
					return
				}
				if fields["reason"] != tc.reason {
					t.Errorf("unexpected reason %v", fields)
				}
				jsonResponse(w, http.StatusOK, showFixture(sampleID, tc.state, map[string]any{"version": "1.2.3"}))
			}))
			defer server.Close()
			code, stdout, stderr := runServer(t, server.URL, tc.args...)
			if code != ExitOK || stdout == "" || stderr != "" {
				t.Fatalf("result = %d, %q, %q", code, stdout, stderr)
			}
		})
	}
	mustLocalWrite(t, evidence, []byte(strings.TrimSuffix(body, "}")+`,"actor":"other"}`), 0o600)
	code, _, stderr := runCLI(t, map[string]string{"INFRACAIRN_URL": "https://example.test"}, "evidence", "submit", "--file", evidence, sampleID)
	if code != ExitUsage || !strings.Contains(stderr, "Remove actor") {
		t.Fatalf("body-controlled actor accepted: %d, %q", code, stderr)
	}
}

func writeModuleManifest(t *testing.T, dir, filename string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, "manifest.json")
	mustLocalWrite(t, filepath.Join(dir, "network.zip"), data, 0o600)
	s := `{"kind":"module","namespace":"acme","name":"network","system":"aws","version":"2.1.0","archive":{"filename":"` + filename + `"}}`
	mustLocalWrite(t, path, []byte(s), 0o600)
	return path
}

func readUpload(r *http.Request) (map[string]any, map[string][]byte, error) {
	form, err := r.MultipartReader()
	if err != nil {
		return nil, nil, err
	}
	artifacts := map[string][]byte{}
	var manifest map[string]any
	for {
		part, err := form.NextPart()
		if err == io.EOF {
			return manifest, artifacts, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if part.FormName() == "manifest" && manifest == nil {
			if err := json.NewDecoder(part).Decode(&manifest); err != nil {
				return nil, nil, err
			}
		} else if part.FormName() == "artifact" && part.FileName() != "" {
			b, err := io.ReadAll(part)
			if err != nil {
				return nil, nil, err
			}
			artifacts[part.FileName()] = b
		} else {
			return nil, nil, errors.New("unexpected multipart field")
		}
	}
}

func TestPublishStreamsCheckedBytesAndReconcilesAReplyLostAfterWrite(t *testing.T) {
	dir := t.TempDir()
	data := []byte("carried candidate bytes")
	path := writeModuleManifest(t, dir, "network.zip", data)
	artifactHash := sha256.Sum256(data)
	idHash := sha256.Sum256([]byte("module//acme/network/aws/2.1.0"))
	id := hex.EncodeToString(idHash[:])
	var writes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/releases" {
			t.Errorf("unexpected upload %s %s", r.Method, r.URL.Path)
		}
		manifest, files, err := readUpload(r)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		archive, ok := manifest["archive"].(map[string]any)
		if !ok || archive["sha256"] != hex.EncodeToString(artifactHash[:]) ||
			archive["size"] != float64(len(data)) || len(files) != 1 || !bytes.Equal(files["network.zip"], data) {
			t.Errorf("multipart manifest or bytes differ: %v, %v", manifest, len(files))
		}
		if writes.Add(1) == 1 {
			// The initial stage has committed. Deliberately lose the response.
			panic(http.ErrAbortHandler)
		}
		// The test explicitly repeats the same stage after reconciliation.
		jsonResponse(w, http.StatusOK, showFixture(id, "candidate", manifest))
	}))
	defer server.Close()

	code, stdout, stderr := runServer(t, server.URL, "publish", "--manifest", path)
	var got failure
	if err := json.Unmarshal([]byte(stderr), &got); err != nil {
		t.Fatalf("bad stderr %q: %v", stderr, err)
	}
	if code != ExitUnavailable || stdout != "" || writes.Load() != 1 ||
		got.Outcome != "unknown" || !strings.Contains(got.Recovery, "infracairn show "+id) {
		t.Fatalf("missing uncertain-write semantics: %d, %s, %+v, writes: %d", code, stdout, got, writes.Load())
	}
	code, stdout, stderr = runServer(t, server.URL, "publish", "--manifest", path)
	if code != ExitOK || !strings.Contains(stdout, id) || writes.Load() != 2 || stderr != "" {
		t.Fatalf("explicit exact replay failed: %d, %q, %q", code, stdout, stderr)
	}
}

func TestPublishRefusesUntrustedLocalFilesAndFalseStageSuccess(t *testing.T) {
	t.Run("bad input never reaches registry", func(t *testing.T) {
		dir := t.TempDir()
		path := writeModuleManifest(t, dir, "../network.zip", []byte("untrusted path"))
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer server.Close()
		assertLocalFailure := func() {
			t.Helper()
			if code, _, _ := runServer(t, server.URL, "publish", "--manifest", path); code != ExitUsage ||
				calls.Load() != 0 {
				t.Fatalf("expected local failure, got %d and %d network calls", code, calls.Load())
			}
		}
		assertLocalFailure()
		source := filepath.Join(t.TempDir(), "source.zip")
		mustLocalWrite(t, source, []byte("outside artifact root"), 0o600)
		path = writeModuleManifest(t, dir, "link.zip", []byte("ordinary file"))
		if err := os.Symlink(source, filepath.Join(dir, "link.zip")); err != nil {
			t.Fatal(err)
		}
		assertLocalFailure()
		mustLocalWrite(t, path, []byte(`{"kind":"module","namespace":"acme","name":"network","system":"aws","version":"2.1.0","archive":{"filename":"network.zip","sha256":"`+sampleDigest+`"}}`), 0o600)
		assertLocalFailure()
	})

	t.Run("wrong bytes in a claimed successful response", func(t *testing.T) {
		path := writeModuleManifest(t, t.TempDir(), "network.zip", []byte("candidate bytes"))
		idHash := sha256.Sum256([]byte("module//acme/network/aws/2.1.0"))
		id := hex.EncodeToString(idHash[:])
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m, _, err := readUpload(r)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			m["archive"].(map[string]any)["sha256"] = sampleDigest
			jsonResponse(w, http.StatusCreated, showFixture(id, "candidate", m))
		}))
		defer server.Close()
		code, stdout, stderr := runServer(t, server.URL, "publish", "--manifest", path)
		if code != ExitUnavailable || stdout != "" || !strings.Contains(stderr, "invalid_response") {
			t.Fatalf("false success accepted: %d, %q, %q", code, stdout, stderr)
		}
	})
}

func TestMutationCancellationReportsUncertainty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		<-r.Context().Done()
	}))
	defer server.Close()
	code, stdout, stderr := runCLI(t, map[string]string{"INFRACAIRN_URL": server.URL},
		"--allow-http-loopback", "--timeout", "30ms", "promote", "--reason", "policy check", sampleID)
	if code != ExitUnavailable || stdout != "" || !strings.Contains(stderr, "operation_outcome") {
		t.Fatalf("result = %d, %q, %q", code, stdout, stderr)
	}
}

func TestInjectedContextStopsTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"--url", "https://example.test", "whoami"}, &stdout, &stderr, func(string) string { return "" })
	if code != ExitUnavailable || stdout.Len() != 0 || !strings.Contains(stderr.String(), "cancelled") {
		t.Fatalf("result = %d, %q, %q", code, stdout.String(), stderr.String())
	}
}

func TestProviderMultipartUsesEveryDeclaredAsset(t *testing.T) {
	dir := t.TempDir()
	assets := map[string][]byte{
		"terraform-provider-network_2.1.0_linux_amd64.zip":  []byte("fixture linux amd64"),
		"terraform-provider-network_2.1.0_darwin_arm64.zip": []byte("fixture darwin arm64"),
		"terraform-provider-network_2.1.0_SHA256SUMS":       []byte("fixture sum"),
		"terraform-provider-network_2.1.0_SHA256SUMS.sig":   []byte("fixture signature"),
	}
	for name, data := range assets {
		mustLocalWrite(t, filepath.Join(dir, name), data, 0o600)
	}
	manifestPath := filepath.Join(dir, "provider.json")
	doc := `{
	  "kind":"provider","namespace":"acme","name":"network","version":"2.1.0",
	  "platforms":[
	    {"os":"linux","arch":"amd64","archive":{"filename":"terraform-provider-network_2.1.0_linux_amd64.zip"}},
	    {"os":"darwin","arch":"arm64","archive":{"filename":"terraform-provider-network_2.1.0_darwin_arm64.zip"}}
	  ],
	  "checksums":{"filename":"terraform-provider-network_2.1.0_SHA256SUMS"},
	  "signature":{"filename":"terraform-provider-network_2.1.0_SHA256SUMS.sig"},
	  "protocols":["6.0"],"signing_key":{"ascii_armor":"fixture"}
	}`
	mustLocalWrite(t, manifestPath, []byte(doc), 0o600)
	idHash := sha256.Sum256([]byte("provider//acme/network//2.1.0"))
	id := hex.EncodeToString(idHash[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manifest, files, err := readUpload(r)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(files) != len(assets) {
			t.Errorf("received %d distinct parts, want %d", len(files), len(assets))
		}
		specs, ok := artifactSpecs(manifest)
		if !ok || len(specs) != len(assets) {
			t.Error("did not receive the full resolved provider matrix")
		}
		for _, spec := range specs {
			name, _ := spec["filename"].(string)
			data, known := assets[name]
			digest := sha256.Sum256(data)
			if !known || !bytes.Equal(files[name], data) ||
				spec["sha256"] != hex.EncodeToString(digest[:]) || spec["size"] != float64(len(data)) {
				t.Errorf("artifact %q did not arrive with exact bytes and metadata", name)
			}
		}
		jsonResponse(w, http.StatusCreated, showFixture(id, "candidate", manifest))
	}))
	defer server.Close()
	code, stdout, stderr := runServer(t, server.URL, "publish", "--manifest", manifestPath)
	if code != ExitOK || !strings.Contains(stdout, id) || stderr != "" {
		t.Fatalf("provider upload failed: %d / %q / %q", code, stdout, stderr)
	}
}

func TestRegistryStatusReportsAllowlistedChecksWithoutLeakingRemoteText(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/status" {
			t.Error("wrong status route")
		}
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{
			"database": "ready", "storage_status": "unavailable", "storage": fixtureToken, "message": fixtureToken,
		})
	}))
	defer server.Close()
	code, stdout, stderr := runServer(t, server.URL, "status")
	var got failure
	if err := json.Unmarshal([]byte(stderr), &got); err != nil {
		t.Fatal(err)
	}
	if code != ExitUnavailable || stdout != "" || strings.Contains(stderr, fixtureToken) ||
		got.Code != "registry_unready" || got.Checks["storage_status"] != "unavailable" {
		t.Fatalf("status failure lost diagnostics or exposed remote text, exit=%d, code=%s", code, got.Code)
	}
}

func TestUnauthorizedTLSCertificateCannotReceiveBearer(t *testing.T) {
	var reached atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		jsonResponse(w, http.StatusOK, map[string][]string{"packages": {}})
	}))
	defer server.Close()
	code, stdout, stderr := runServer(t, server.URL, "search")
	if code != ExitUnavailable || stdout != "" || reached.Load() != 0 || strings.Contains(stderr, fixtureToken) {
		t.Fatalf("untrusted TLS was not refused safely, exit=%d, handler calls=%d", code, reached.Load())
	}
}
