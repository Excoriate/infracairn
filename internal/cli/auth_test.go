package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkloadExchangeWritesOnlyNewPrivateFile(t *testing.T) {
	const subject = "fixture.local.signature"
	const bearer = "registry-issued.fixture"
	var exchanges atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/workload":
			exchanges.Add(1)
			var body map[string]string
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" ||
				json.NewDecoder(r.Body).Decode(&body) != nil || body["subject_token"] != subject {
				t.Error("exchange did not send the exact workload token without unrelated authorization")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]string{
				"access_token": bearer, "token_type": "Bearer", "expires_at": time.Now().Add(time.Minute).Format(time.RFC3339),
			})
		case "/api/v1/whoami":
			if r.Header.Get("Authorization") != "Bearer "+bearer {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			jsonResponse(w, http.StatusOK, map[string]any{"actor": "Release workflow", "roles": []string{"publisher"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	input, output := filepath.Join(dir, "source.jwt"), filepath.Join(dir, "registry.token")
	mustLocalWrite(t, input, []byte(subject+"\n"), 0600)
	command := []string{"--url", server.URL, "--allow-http-loopback", "auth", "workload",
		"--subject-token-file", input, "--out", output}
	code, stdout, stderr := runCLI(t, map[string]string{"INFRACAIRN_TOKEN": "unrelated-fixture-token"}, command...)
	if code != ExitOK || stderr != "" || strings.Contains(stdout, bearer) || strings.Contains(stdout, subject) ||
		!strings.Contains(stdout, "expires_at") {
		t.Fatal("expected a safe expiry receipt from the exchange")
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("expected a private credential file")
	}
	code, _, _ = runCLI(t, nil, command...)
	if code != ExitUsage || exchanges.Load() != 1 {
		t.Fatal("existing credential file was not refused before exchange")
	}
	code, stdout, _ = runCLI(t, nil, "--url", server.URL, "--allow-http-loopback", "--token-file", output, "whoami")
	if code != ExitOK || !strings.Contains(stdout, "Release workflow") {
		t.Fatal("saved credential was not accepted by the next command")
	}
}
