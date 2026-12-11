package catalog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/Excoriate/infracairn/internal/attestation"
)

const testSBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`

func TestArtifactAttestationExactAdmissionAndOptionalLifecycle(t *testing.T) {
	db, ctx := testCatalog(t)
	ns := "attestation-module"
	mustNamespace(t, db, Namespace{Name: ns})
	first := mustStage(t, db, testModule(ns, "1.0.0", "archive bytes"))
	second := mustStage(t, db, testModule(ns, "1.1.0", "archive bytes"))
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	submit := signArtifactFixture(t, attestation.Binding{
		Namespace: ns, ReleaseID: first.ID, ArchiveSHA256: first.Manifest.Archive.SHA256,
	}, private)
	trust := attestation.Trust{ns: {submit.KeyID: public}}
	wrongTrust := attestation.Trust{"unrelated": {submit.KeyID: public}}
	if _, _, err := db.RecordArtifactAttestation(ctx, submit, wrongTrust, "publisher"); !errors.Is(err, attestation.ErrTrust) {
		t.Fatalf("another namespace authorized a valid signature: %v", err)
	}
	wrongDigest := submit.Binding
	wrongDigest.ArchiveSHA256 = Digest([]byte("other package bytes"))
	if _, _, err := db.RecordArtifactAttestation(ctx, signArtifactFixture(t, wrongDigest, private), trust, "publisher"); !errors.Is(err, attestation.ErrBinding) {
		t.Fatalf("catalog accepted supplied digest outside the release: %v", err)
	}

	type result struct {
		entry   ArtifactAttestation
		created bool
		err     error
	}
	var writers sync.WaitGroup
	results := make(chan result, 2)
	for range 2 {
		writers.Go(func() {
			entry, created, err := db.RecordArtifactAttestation(ctx, submit, trust, "publisher")
			results <- result{entry, created, err}
		})
	}
	writers.Wait()
	close(results)
	var entry ArtifactAttestation
	created := 0
	for got := range results {
		if got.err != nil || entry.ID != "" && got.entry != entry {
			t.Fatalf("identical retries did not return the same committed record: %v", got.err)
		}
		if got.created {
			created++
		}
		entry = got.entry
	}
	if created != 1 || entry.ID == "" || entry.Status != "publisher-submitted" || entry.Actor != "publisher" ||
		entry.SignerKeySHA256 != Digest(public) || entry.ObservedAt.IsZero() {
		t.Fatalf("incorrect admitted attestation receipt: %+v, created %d", entry, created)
	}
	listed, err := db.ArtifactAttestations(ctx, first.ID)
	if err != nil || len(listed) != 1 || listed[0] != entry {
		t.Fatalf("wrong exact-release summary after retry: %+v, %v", listed, err)
	}
	document, err := db.ArtifactAttestation(ctx, first.ID, entry.ID)
	if err != nil || document.ArtifactAttestation != entry || !bytes.Equal(document.Document, submit.Document) || !bytes.Equal(document.Signature, submit.Signature) {
		t.Fatalf("stored document did not keep its original bytes and signature: %v", err)
	}
	if _, err := db.ArtifactAttestation(ctx, second.ID, entry.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("publisher records crossed release identities using the same archive: %v", err)
	}
	if empty, err := db.ArtifactAttestations(ctx, second.ID); err != nil || len(empty) != 0 {
		t.Fatalf("unexpected attached record on a release with identical artifact bytes: %+v, %v", empty, err)
	}
	if promoted, err := db.Promote(ctx, second.ID, "approver", "no optional documents"); err != nil || promoted.Access != Active {
		t.Fatalf("optional publisher documents blocked ordinary promotion: %v", err)
	}
	if _, err := db.Revoke(ctx, first.ID, "approver", "fixture revocation"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.RecordArtifactAttestation(ctx, submit, trust, "publisher"); !errors.Is(err, ErrState) {
		t.Fatalf("revoked release accepted publisher documents: %v", err)
	}
	events, err := db.Audit(ctx, ns, 20)
	if err != nil {
		t.Fatal(err)
	}
	recorded := 0
	for _, event := range events {
		if event.Action == "release.attestation_recorded" {
			if event.ReleaseID != first.ID || event.Actor != "publisher" || event.Reason != entry.ID {
				t.Fatalf("audit did not record the scoped admission: %+v", event)
			}
			recorded++
		}
	}
	if recorded != 1 {
		t.Fatalf("audit recorded %d copies of the admitted event", recorded)
	}
}

func TestArtifactAttestationProviderPlatformAndCorruption(t *testing.T) {
	db, ctx := testCatalog(t)
	ns := "attestation-provider"
	mustNamespace(t, db, Namespace{Name: ns})
	makeArtifact := func(name string) Artifact {
		return Artifact{Filename: name, SHA256: Digest([]byte(name)), Size: int64(len(name))}
	}
	archive := makeArtifact("provider_linux_arm64.zip")
	checksums, signature := makeArtifact("checksums"), makeArtifact("checksums.sig")
	r := mustStage(t, db, Manifest{
		Address: Address{Kind: Provider, Namespace: ns, Name: "fixture"}, Version: "1.0.0", Protocols: []string{"5.0"},
		Platforms: []Platform{{OS: "linux", Arch: "arm64", Archive: archive},
			{OS: "darwin", Arch: "arm64", Archive: makeArtifact("provider_darwin_arm64.zip")}},
		Checksums: &checksums, Signature: &signature, Key: &SigningKey{ID: "fixture", Fingerprint: "fixture"},
	})
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding := attestation.Binding{Namespace: ns, ReleaseID: r.ID, ArchiveSHA256: archive.SHA256, OS: "linux", Arch: "arm64"}
	submission := signArtifactFixture(t, binding, private)
	trust := attestation.Trust{ns: {submission.KeyID: public}}
	wrongPlatform := binding
	wrongPlatform.OS = "darwin"
	for _, b := range []attestation.Binding{wrongPlatform, {Namespace: ns, ReleaseID: r.ID, ArchiveSHA256: archive.SHA256}} {
		if _, _, err := db.RecordArtifactAttestation(ctx, signArtifactFixture(t, b, private), trust, "publisher"); !errors.Is(err, attestation.ErrBinding) {
			t.Fatalf("provider attestation accepted a wrong or missing platform: %v", err)
		}
	}
	entry, created, err := db.RecordArtifactAttestation(ctx, submission, trust, "publisher")
	if err != nil || !created || entry.OS != binding.OS || entry.Arch != binding.Arch {
		t.Fatalf("provider admission failed: %+v, %v", entry, err)
	}
	if _, err := db.sql.ExecContext(ctx, `UPDATE artifact_attestations SET document=$1 WHERE id=$2`, []byte(testSBOM+"\n"), entry.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ArtifactAttestation(ctx, r.ID, entry.ID); !errors.Is(err, ErrAttestationIntegrity) {
		t.Fatalf("changed stored bytes passed historical verification: %v", err)
	}
	if _, _, err := db.RecordArtifactAttestation(ctx, submission, trust, "publisher"); !errors.Is(err, ErrAttestationIntegrity) {
		t.Fatalf("identical retry acknowledged a corrupt stored record: %v", err)
	}
}

func TestSealedProjectionHidesPreviouslyStoredAttestations(t *testing.T) {
	db, ctx := testCatalog(t)
	ns := "attestation-sealed"
	mustNamespace(t, db, Namespace{Name: ns})
	r := mustStage(t, db, testModule(ns, "1.0.0", "archive bytes"))
	if _, err := db.Promote(ctx, r.ID, "approver", "fixture"); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := signArtifactFixture(t, attestation.Binding{Namespace: ns, ReleaseID: r.ID, ArchiveSHA256: r.Manifest.Archive.SHA256}, private)
	entry, _, err := db.RecordArtifactAttestation(ctx, s, attestation.Trust{ns: {s.KeyID: public}}, "publisher")
	if err != nil {
		t.Fatal(err)
	}
	// Model an old attachment physically present beside a sealed projection.
	// The public recovery path does not admit old local rows as source records.
	if _, err := db.sql.ExecContext(ctx, `INSERT INTO recovery_projection(release_id) VALUES($1)`, r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.sql.ExecContext(ctx, `UPDATE recovery_control SET sealed=TRUE WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if got, err := db.Get(ctx, r.ID); err != nil || got.Access != Active {
		t.Fatalf("negative control has no visible projected release: %+v, %v", got, err)
	}
	if listed, err := db.ArtifactAttestations(ctx, r.ID); err != nil || len(listed) != 0 {
		t.Fatalf("sealed release listed an unimported attestation: %+v, %v", listed, err)
	}
	if _, err := db.ArtifactAttestation(ctx, r.ID, entry.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sealed release exposed an unimported document: %v", err)
	}
}

func signArtifactFixture(t *testing.T, binding attestation.Binding, key ed25519.PrivateKey) attestation.Submission {
	t.Helper()
	submission, err := attestation.Sign(attestation.Submission{Binding: binding, Format: attestation.CycloneDX, Document: []byte(testSBOM), KeyID: "ci"}, key)
	if err != nil {
		t.Fatal(err)
	}
	return submission
}
