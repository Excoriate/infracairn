package auditcopy_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/auditcopy"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func TestAuditCopyPreservesCatalogDigestAndEvents(t *testing.T) {
	selection, events := fixture()
	signer, public := testSigner(t, "audit-v1")
	archive, manifest := export(t, selection, events, signer)
	repeated, other := export(t, selection, events, signer)
	if !bytes.Equal(archive, repeated) || manifest.CheckpointSHA256() != other.CheckpointSHA256() {
		t.Fatal("same inputs did not produce the same archive and checkpoint")
	}
	var expectedBody bytes.Buffer
	encoder := json.NewEncoder(&expectedBody)
	for _, event := range events {
		if err := encoder.Encode(catalog.Event(event)); err != nil {
			t.Fatal(err)
		}
	}
	_, gotBody, ok := bytes.Cut(archive, []byte{'\n'})
	if !ok || !bytes.Equal(gotBody, expectedBody.Bytes()) || manifest.EventsSHA256 != shaDigest(expectedBody.Bytes()) {
		t.Fatal("audit stream differs from the original catalog event encoding")
	}
	if manifest.Count != len(events) || !reflect.DeepEqual(manifest.Namespaces, []string{"", "Private", "public"}) {
		t.Fatalf("snapshot count or exact scopes changed: %+v", manifest)
	}
	trust := trustFor(manifest, public)
	var read []auditcopy.Event
	checked, err := auditcopy.Inspect(t.Context(), bytes.NewReader(archive), trust, func(event auditcopy.Event) error {
		read = append(read, event)
		return nil
	})
	if err != nil || !reflect.DeepEqual(read, events) || checked.CheckpointSHA256() != manifest.CheckpointSHA256() {
		t.Fatalf("verified event timeline did not round-trip: %v", err)
	}
}

func TestAuditCopyRejectsMalformedStaleAndTamperedStreamsBeforeVisit(t *testing.T) {
	selection, events := fixture()
	signer, public := testSigner(t, "trusted")
	archive, manifest := export(t, selection, events, signer)
	trust := trustFor(manifest, public)
	header, body, _ := bytes.Cut(archive, []byte{'\n'})
	lines := bytes.SplitAfter(body, []byte{'\n'})
	var signature struct {
		Manifest  auditcopy.Manifest `json:"manifest"`
		Signature []byte             `json:"signature"`
	}
	if err := json.Unmarshal(header, &signature); err != nil {
		t.Fatal(err)
	}
	signature.Signature[0] ^= 0x80
	newHeader, err := json.Marshal(signature)
	if err != nil {
		t.Fatal(err)
	}
	freshSelection := selection
	freshSelection.Cutoff = selection.Cutoff.Add(time.Hour)
	_, freshManifest := export(t, freshSelection, events, signer)
	wrongScope := trust
	wrongScope.Namespaces = []string{"public"}
	missingPin := trust
	missingPin.CheckpointSHA256 = ""
	wrongKey := trust
	_, unrelatedPublic := testSigner(t, "another")
	wrongKey.Keys = map[string]ed25519.PublicKey{manifest.SignerKeyID: unrelatedPublic}
	maliciousScope := append([]auditcopy.Event(nil), events...)
	maliciousScope[2].Namespace = "Secret"
	unauthorized, unauthorizedTrust := signedStream(t, manifest, maliciousScope, signer, public)
	duplicate := append([]auditcopy.Event(nil), events...)
	duplicate[2].ID = duplicate[0].ID
	repeated, repeatedTrust := signedStream(t, manifest, duplicate, signer, public)
	postCutoff := append([]auditcopy.Event(nil), events...)
	postCutoff[2].Time = manifest.Cutoff.Add(time.Millisecond)
	late, lateTrust := signedStream(t, manifest, postCutoff, signer, public)
	tooMany := manifest
	tooMany.Count = auditcopy.MaxEvents + 1
	signedTooMany := signRaw(t, tooMany, body, signer)
	controls := []struct {
		name  string
		input []byte
		trust auditcopy.Trust
		want  error
	}{
		{"content mutated after signing", bytes.Replace(archive, []byte("decommissioned"), []byte("reinstated"), 1), trust, auditcopy.ErrDigest},
		{"signature mutated", bytes.Join([][]byte{newHeader, body}, []byte{'\n'}), trust, auditcopy.ErrTrust},
		{"truncated final record", archive[:len(archive)-1], trust, auditcopy.ErrFormat},
		{"trailing bytes", append(bytes.Clone(archive), '\n'), trust, auditcopy.ErrFormat},
		{"duplicate event key", bytes.Replace(archive, []byte(`"id":"e-01"`), []byte(`"id":"e-01","id":"e-01"`), 1), trust, auditcopy.ErrFormat},
		{"wrong event order", bytes.Join([][]byte{header, {'\n'}, lines[1], lines[0], lines[2]}, nil), trust, auditcopy.ErrFormat},
		{"oversized event", bytes.Join([][]byte{header, {'\n'}, bytes.Repeat([]byte{'a'}, auditcopy.MaxEventBytes+1), {'\n'}}, nil), trust, auditcopy.ErrFormat},
		{"oversized declared count", signedTooMany, trustFor(tooMany, public), auditcopy.ErrFormat},
		{"correctly signed out-of-scope event", unauthorized, unauthorizedTrust, auditcopy.ErrTrust},
		{"correctly signed duplicate identity", repeated, repeatedTrust, auditcopy.ErrFormat},
		{"correctly signed event after cutoff", late, lateTrust, auditcopy.ErrFormat},
		{"independent scope differs", archive, wrongScope, auditcopy.ErrTrust},
		{"independent key differs", archive, wrongKey, auditcopy.ErrTrust},
		{"missing independent pin", archive, missingPin, auditcopy.ErrMarker},
		{"valid historical data with a newer checkpoint pin", archive, trustFor(freshManifest, public), auditcopy.ErrMarker},
	}
	for _, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			visits := 0
			_, err := auditcopy.Inspect(t.Context(), bytes.NewReader(control.input), control.trust, func(auditcopy.Event) error {
				visits++
				return nil
			})
			if !errors.Is(err, control.want) || visits != 0 {
				t.Fatalf("verification returned %v after exposing %d events; want %v", err, visits, control.want)
			}
		})
	}
}

func TestExportStopsBeforeEmittingAnythingOnRejectedSource(t *testing.T) {
	selection, events := fixture()
	signer, _ := testSigner(t, "audit-v1")
	var output bytes.Buffer
	_, err := auditcopy.Export(t.Context(), &output, selection, func(_ context.Context, visit func(auditcopy.Event) error) error {
		_ = visit(events[0])
		unauthorized := events[1]
		unauthorized.Namespace = "Other"
		_ = visit(unauthorized)
		_ = visit(events[2])
		return nil
	}, signer)
	if !errors.Is(err, auditcopy.ErrTrust) || output.Len() != 0 {
		t.Fatalf("source hid a visitor error but export returned %v and %d bytes", err, output.Len())
	}
	selection.Namespaces = []string{"private", "private"}
	if _, err := auditcopy.Export(t.Context(), &output, selection, fromEvents(events), signer); !errors.Is(err, auditcopy.ErrFormat) {
		t.Fatalf("duplicate namespace accepted: %v", err)
	}
}

func TestImportIsAtomicReadOnlyAndAcceptsOnlyIdenticalRetry(t *testing.T) {
	selection, events := fixture()
	signer, public := testSigner(t, "original")
	archive, manifest := export(t, selection, events, signer)
	trust := trustFor(manifest, public)
	dir := t.TempDir()
	path := filepath.Join(dir, "history.arc")
	if _, err := auditcopy.Import(t.Context(), bytes.NewReader(archive[:len(archive)-1]), path, trust); !errors.Is(err, auditcopy.ErrFormat) {
		t.Fatalf("incomplete archive import: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed import left visible files: %v", err)
	}
	var writers sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		writers.Go(func() {
			_, err := auditcopy.Import(t.Context(), bytes.NewReader(archive), path, trust)
			results <- err
		})
	}
	writers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("concurrent identical import did not reconcile: %v", err)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("import did not create an owner-readable archive: %v", err)
	}
	rotated, rotatedPublic := testSigner(t, "rotated")
	alternate, other := export(t, selection, events, rotated)
	if other.CheckpointSHA256() != manifest.CheckpointSHA256() || bytes.Equal(archive, alternate) {
		t.Fatal("checkpoint depends on signing key or expected distinct signatures were absent")
	}
	trust.Keys[rotated.KeyID] = rotatedPublic
	if _, err := auditcopy.Import(t.Context(), bytes.NewReader(alternate), path, trust); !errors.Is(err, auditcopy.ErrConflict) {
		t.Fatalf("import overwrote archive with different signed bytes: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, archive) {
		t.Fatalf("existing archive changed after a refused replacement: %v", err)
	}
	symlink := filepath.Join(dir, "symlink.arc")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := auditcopy.Import(t.Context(), bytes.NewReader(archive), symlink, trust); !errors.Is(err, auditcopy.ErrConflict) {
		t.Fatalf("import followed a destination symlink: %v", err)
	}
	invalid := filepath.Join(dir, "invalid.arc")
	if err := os.WriteFile(invalid, []byte("other file\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := auditcopy.Import(t.Context(), bytes.NewReader(archive), invalid, trust); !errors.Is(err, auditcopy.ErrConflict) || errors.Is(err, auditcopy.ErrFormat) {
		t.Fatalf("valid incoming archive conflicted with an existing file: %v", err)
	}
}

func TestExportEmptyScopeIncludesItsOwnCheckpoint(t *testing.T) {
	selection, _ := fixture()
	selection.Namespaces = []string{""}
	signer, public := testSigner(t, "audit-v1")
	archive, manifest := export(t, selection, nil, signer)
	if manifest.Count != 0 || !reflect.DeepEqual(manifest.Namespaces, []string{""}) || manifest.EventsSHA256 != shaDigest(nil) {
		t.Fatalf("wrong zero-record system scope: %+v", manifest)
	}
	if _, err := auditcopy.Verify(t.Context(), bytes.NewReader(archive), trustFor(manifest, public)); err != nil {
		t.Fatal(err)
	}
}

func fixture() (auditcopy.Selection, []auditcopy.Event) {
	cutoff := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	selection := auditcopy.Selection{Registry: "demo", Namespaces: []string{"public", "Private", ""}, Cutoff: cutoff}
	events := []auditcopy.Event{
		{ID: "e-01", Actor: "operator", Action: "storage.migration.frozen", Time: cutoff.Add(-time.Hour)},
		{ID: "e-02", Namespace: "Private", ReleaseID: strings.Repeat("a", 64), Actor: "reviewer", Action: "release.revoked", Reason: "decommissioned & retained", Time: cutoff.Add(-10 * time.Millisecond)},
		{ID: "e-03", Namespace: "public", Actor: "publisher", Action: "namespace.configured", Time: cutoff},
	}
	return selection, events
}

func export(t *testing.T, selection auditcopy.Selection, events []auditcopy.Event, signer auditcopy.Signer) ([]byte, auditcopy.Manifest) {
	t.Helper()
	var output bytes.Buffer
	manifest, err := auditcopy.Export(t.Context(), &output, selection, fromEvents(events), signer)
	if err != nil {
		t.Fatal(err)
	}
	return output.Bytes(), manifest
}

func fromEvents(events []auditcopy.Event) auditcopy.Source {
	return func(_ context.Context, visit func(auditcopy.Event) error) error {
		for _, event := range events {
			if err := visit(event); err != nil {
				return err
			}
		}
		return nil
	}
}

func testSigner(t *testing.T, keyID string) (auditcopy.Signer, ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return auditcopy.Signer{KeyID: keyID, PrivateKey: private}, public
}

func trustFor(file auditcopy.Manifest, key ed25519.PublicKey) auditcopy.Trust {
	return auditcopy.Trust{Registry: file.Registry, Namespaces: file.Namespaces, CheckpointSHA256: file.CheckpointSHA256(),
		Keys: map[string]ed25519.PublicKey{file.SignerKeyID: key}}
}

func shaDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func signedStream(t *testing.T, manifest auditcopy.Manifest, events []auditcopy.Event, signer auditcopy.Signer, public ed25519.PublicKey) ([]byte, auditcopy.Trust) {
	t.Helper()
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			t.Fatal(err)
		}
	}
	manifest.EventsSHA256 = shaDigest(body.Bytes())
	return signRaw(t, manifest, body.Bytes(), signer), trustFor(manifest, public)
}

func signRaw(t *testing.T, manifest auditcopy.Manifest, body []byte, signer auditcopy.Signer) []byte {
	t.Helper()
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	record := struct {
		Manifest  auditcopy.Manifest `json:"manifest"`
		Signature []byte             `json:"signature"`
	}{manifest, ed25519.Sign(signer.PrivateKey, append([]byte("infracairn-audit-backup-v1\x00"), encoded...))}
	if err := json.NewEncoder(&wire).Encode(record); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(&wire, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	return wire.Bytes()
}
