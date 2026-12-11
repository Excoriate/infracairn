package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
)

func TestLocalEvidenceSigning(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "workflow.key")
	code, out, stderr := runCLI(t, nil, "evidence", "keygen", "--out", keyFile)
	var keys map[string]string
	if code != ExitOK || stderr != "" || json.Unmarshal([]byte(out), &keys) != nil {
		t.Fatal("key generation failed")
	}
	public, err := base64.RawURLEncoding.DecodeString(keys["ed25519_public_key"])
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatal("invalid public key")
	}
	original, err := os.ReadFile(keyFile)
	if err != nil || strings.Contains(out, strings.TrimSpace(string(original))) {
		t.Fatal("key output disclosed private material or failed to persist it")
	}
	code, _, _ = runCLI(t, nil, "evidence", "keygen", "--out", keyFile)
	after, err := os.ReadFile(keyFile)
	if code != ExitUsage || err != nil || string(after) != string(original) {
		t.Fatal("key generation did not refuse an existing destination")
	}
	archive := []byte("disposable candidate fixture")
	archivePath := filepath.Join(dir, "candidate.zip")
	reportPath := filepath.Join(dir, "report.json")
	now := time.Now().UTC().Truncate(time.Second)
	report := catalog.Evidence{
		Profile: "network", Candidate: catalog.Digest(archive), Lock: sampleDigest, Fixture: sampleDigest,
		Engine: "opentofu", EngineVersion: "1.13.11", Target: "linux_amd64",
		Test: "validate", RunID: "test-run", Result: "pass", ObservedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	reportBytes, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	mustLocalWrite(t, archivePath, archive, 0600)
	mustLocalWrite(t, reportPath, reportBytes, 0600)
	command := []string{"evidence", "sign", "--file", reportPath, "--artifact", archivePath,
		"--key-file", keyFile, "--workflow", "oidc:workload:network", sampleID}
	code, out, stderr = runCLI(t, nil, command...)
	if code != ExitOK || stderr != "" || json.Unmarshal([]byte(out), &report) != nil ||
		report.ReleaseID != sampleID || report.ObservedDigest != catalog.Digest(archive) ||
		report.Actor != "" || report.Workflow != "" {
		t.Fatalf("unexpected report binding or signing failure: %s", stderr)
	}
	signature, err := base64.RawURLEncoding.DecodeString(report.Signature)
	if err != nil {
		t.Fatal(err)
	}
	report.Workflow = "oidc:workload:network"
	check := func(e catalog.Evidence) bool {
		t.Helper()
		statement, err := catalog.EvidenceStatement(e)
		return err == nil && ed25519.Verify(public, statement, signature)
	}
	if !check(report) {
		t.Fatal("signature did not validate with the authenticated workflow")
	}
	report.Workflow = "oidc:workload:another-tenant"
	if check(report) {
		t.Fatal("signature accepted a different workflow")
	}
	mustLocalWrite(t, archivePath, []byte("different bytes"), 0600)
	code, out, _ = runCLI(t, nil, command...)
	if code != ExitUsage || out != "" {
		t.Fatal("signed an unexpected archive")
	}
}

func TestExplainProviderConstraintsWithoutRegistry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "query.json")
	mustLocalWrite(t, path, []byte(`{
	  "provider_address":"registry.terraform.io/hashicorp/azurerm",
	  "requirements":[{"module":"network","constraint":">=4.0.0"},
	                 {"module":"applications","constraint":"<4.0.0"}],
	  "versions":[{"version":"4.0.0"},{"version":"3.5.0"}],
	  "complete_requirements":true,"complete_catalog":true
	}`), 0600)
	code, out, stderr := runCLI(t, nil, "constraints", "explain", "--file", path)
	var result contracts.ConstraintResult
	if code != ExitOK || stderr != "" || json.Unmarshal([]byte(out), &result) != nil ||
		result.Status != contracts.ConstraintConflict || len(result.Conflict) != 2 {
		t.Fatalf("unexpected offline constraint result: %d %s %s", code, out, stderr)
	}
}
