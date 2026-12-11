package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMirrorCommands(t *testing.T) {
	const id = "random-1-2-3"
	manifest := map[string]any{
		"kind": "mirror", "origin": "registry.example.com", "namespace": "fixture",
		"name": "random", "version": "1.2.3",
	}
	releaseID := readCoordinate(manifest).id()
	intent := map[string]any{
		"id": id, "address": manifest, "version": "1.2.3", "suppressed": false,
		"platforms": []map[string]string{{"os": "linux", "arch": "amd64"}},
		"release":   map[string]string{"id": releaseID, "manifest_sha256": sampleDigest, "state": "candidate"},
	}
	for _, tc := range []struct {
		action   string
		method   string
		path     string
		status   int
		response any
	}{
		{"list", http.MethodGet, mirrorIntentPath, http.StatusOK, map[string]any{"intents": []any{intent}}},
		{"status", http.MethodGet, mirrorIntentPath + "/" + id, http.StatusOK, map[string]any{"intent": intent}},
		{"sync", http.MethodPost, mirrorIntentPath + "/" + id + "/sync", http.StatusCreated,
			map[string]any{"intent_id": id, "created": true, "release": showFixture(releaseID, "candidate", manifest)}},
		{"sync", http.MethodPost, mirrorIntentPath + "/" + id + "/sync", http.StatusOK,
			map[string]any{"intent_id": id, "created": false, "release": showFixture(releaseID, "active", manifest)}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.Path != tc.path || r.ContentLength != 0 || r.URL.RawQuery != "" {
					t.Errorf("unexpected mirror command request: %s %s", r.Method, r.URL.Path)
				}
				jsonResponse(w, tc.status, tc.response)
			}))
			defer server.Close()
			args := []string{"mirror", tc.action}
			if tc.action != "list" {
				args = append(args, id)
			}
			code, output, failure := runServer(t, server.URL, args...)
			if code != ExitOK || !strings.Contains(output, id) || failure != "" {
				t.Fatalf("mirror %s exit=%d, stdout=%q, stderr=%q", tc.action, code, output, failure)
			}
		})
	}
}

func TestMirrorSyncAmbiguityRequiresReadback(t *testing.T) {
	const id = "random-1-2-3"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{
			"code": "mirror_upstream_unavailable", "message": "untrusted upstream response text",
		})
	}))
	defer server.Close()
	code, output, failure := runServer(t, server.URL, "mirror", "sync", id)
	if code != ExitUnavailable || output != "" || !strings.Contains(failure, `"operation_outcome":"unknown"`) ||
		!strings.Contains(failure, "infracairn mirror status "+id) || strings.Contains(failure, "untrusted upstream") {
		t.Fatalf("ambiguous response exit=%d, output=%q, failure=%q", code, output, failure)
	}
	if request, fail := mirrorCommand([]string{"sync", "https://caller.example.com/arbitrary-target"}); fail == nil || request.path != "" {
		t.Fatal("mirror sync accepted a URL where it needs a configured ID")
	}
}
