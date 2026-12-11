package cli

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateCAIsVerifiedWithoutChangingHostTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusOK, map[string]any{"actor": "private fixture", "roles": []string{}})
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	root := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	mustLocalWrite(t, path, root, 0600)
	if code, _, _ := runCLI(t, nil, "--url", server.URL, "whoami"); code != ExitUnavailable {
		t.Fatal("a private certificate was implicitly trusted")
	}
	if code, out, _ := runCLI(t, nil, "--url", server.URL, "--ca-file", path, "whoami"); code != ExitOK ||
		!strings.Contains(out, "private fixture") {
		t.Fatal("the supplied trust root did not authorize the expected registry")
	}
	if code, _, _ := runCLI(t, nil, "--url", server.URL, "whoami"); code != ExitUnavailable {
		t.Fatal("the scoped CA altered another invocation's trust")
	}
}
