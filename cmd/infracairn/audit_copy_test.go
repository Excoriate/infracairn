package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/auditcopy"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
)

func TestAuditCopyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("INFRACAIRN_DATABASE", "sqlite")
	db, err := catalog.Open(t.Context(), "sqlite", filepath.Join(dir, "catalog.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"platform", "excluded"} {
		if err := db.ConfigureNamespace(t.Context(), catalog.Namespace{Name: ns}, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := db.Audit(t.Context(), "platform", 10)
	if err != nil || len(expected) != 1 {
		t.Fatal("expected a single source event")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(dir, "audit-key.json")
	keyReceipt, err := bundleKeygen([]string{"--key-id", "audit", "--out", private})
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "original.audit")
	invoke := func(args ...string) (int, []byte, string) {
		t.Helper()
		var out, stderr bytes.Buffer
		status := runAuditCopy(t.Context(), args, &out, &stderr)
		return status, out.Bytes(), stderr.String()
	}
	status, received, stderr := invoke("export", "--out", archive, "--signer", private,
		"--registry", "fixture", "--namespaces", "platform", "--data-dir", dir)
	var receipt struct {
		auditcopy.Manifest `json:"manifest"`
		Checkpoint         string `json:"checkpoint_sha256"`
	}
	if status != cli.ExitOK || stderr != "" || json.Unmarshal(received, &receipt) != nil ||
		receipt.Count != 1 || receipt.Checkpoint != receipt.Manifest.CheckpointSHA256() {
		t.Fatalf("audit export failed: %s", stderr)
	}
	keyFields := keyReceipt.(map[string]any)
	trustMaterial, err := json.Marshal(map[string]any{"registry": "fixture", "namespaces": []string{"platform"},
		"checkpoint_sha256": receipt.Checkpoint, "keys": map[string]any{"audit": keyFields["public_key"]}})
	if err != nil {
		t.Fatal(err)
	}
	trust := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(trust, trustMaterial, 0600); err != nil {
		t.Fatal(err)
	}
	events := filepath.Join(dir, "events.jsonl")
	if status, _, stderr := invoke("inspect", "--in", archive, "--trust", trust, "--out", events); status != cli.ExitOK {
		t.Fatalf("audit inspection failed: %s", stderr)
	}
	data, err := os.ReadFile(events)
	var event catalog.Event
	if err != nil || json.Unmarshal(data, &event) != nil || event != expected[0] {
		t.Fatal("offline archive did not preserve the exact selected audit event")
	}
	invalid := filepath.Join(dir, "rejected.jsonl")
	changed := filepath.Join(dir, "policy-nonmatching.json")
	wrong := strings.ReplaceAll(string(trustMaterial), "platform", "excluded")
	if err := os.WriteFile(changed, []byte(wrong), 0600); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := invoke("inspect", "--in", archive, "--trust", changed, "--out", invalid); status != cli.ExitAccess {
		t.Fatal("archive accepted incorrect independently configured scope")
	}
	if _, err := os.Stat(invalid); !os.IsNotExist(err) {
		t.Fatal("inspection published an output under the wrong scope")
	}
}
