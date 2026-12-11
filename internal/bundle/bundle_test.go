package bundle

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
)

const restoreOrigin = "registry.example.com"

type fixture struct {
	source   blob.Store
	manifest Manifest
	trust    Trust
	signer   Signer
	root     catalog.Release
	child    catalog.Release
}

func setup(t *testing.T) fixture {
	t.Helper()
	cutoff := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	ns := []catalog.Namespace{
		{Name: "platform", RequiredProfiles: []string{"z", "a"}},
		{Name: "infra", Public: true},
	}
	policy, err := NamespacePolicyDigest(ns)
	if err != nil {
		t.Fatal(err)
	}
	source := newStorage(t)
	root := module(t, source, "root", "1.1.0", `module "child" {
		source = "registry.example.com/infra/child/aws"
		version = "1.0.0"
	}
	output "region" {
		value = module.child.region
	}`)
	child := module(t, source, "child", "1.0.0", `output "region" { value = "us-east-1" }`)
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{
		SchemaVersion: SchemaVersion,
		Registry:      "infra-prod",
		Scope:         "regional",
		Origin:        restoreOrigin,
		Namespaces:    ns,
		Releases:      []catalog.Release{root, child},
		Checkpoint: Checkpoint{
			Registry: "infra-prod", Scope: "regional", Origin: restoreOrigin, Epoch: 7,
			IssuedAt: cutoff, ExpiresAt: cutoff.Add(24 * time.Hour),
			PolicySHA256: policy, AuditSHA256: catalog.Digest([]byte("previous audit event")),
		},
		InstallSet: &InstallSet{
			Engine: "terraform", EngineVersion: "1.17.3", Targets: []string{"linux_amd64", "darwin_arm64"},
			RootModules: []string{root.ID},
		},
	}
	digest, err := CheckpointDigest(m.Checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{
		source, m, Trust{
			Registry: m.Registry, Scope: m.Scope, Origin: m.Origin, Keys: map[string]ed25519.PublicKey{"origin-01": public},
			CheckpointSHA256: digest, MinimumEpoch: 7, Now: cutoff.Add(time.Hour),
		},
		Signer{"origin-01", secret}, root, child,
	}
}

func newStorage(t *testing.T) blob.Store {
	t.Helper()
	store, err := blob.OpenStore(t.Context(), blob.Config{Directory: filepath.Join(t.TempDir(), "objects")})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func module(t *testing.T, store blob.Store, name, releaseVersion, code string) catalog.Release {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	f, err := zw.Create("main.tf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(code)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	parsed, err := contracts.Analyze(map[string][]byte{"main.tf": []byte(code)})
	if err != nil {
		t.Fatal(err)
	}
	contract, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	artifact := putFixture(t, store, name+".zip", archive.Bytes())
	return release(t, catalog.Manifest{
		Address: catalog.Address{Kind: catalog.Module, Namespace: "infra", Name: name, System: "aws"},
		Version: releaseVersion, Archive: &artifact, Contract: contract,
	})
}

func release(t *testing.T, m catalog.Manifest) catalog.Release {
	t.Helper()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(m.Normalize())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	return catalog.Release{ID: m.ID(), Manifest: m, Digest: catalog.Digest(body), Access: catalog.Active,
		CreatedAt: now, PublishedAt: now.Add(time.Hour), Publisher: "fixture-ci", NamespaceOpen: true}
}

func putFixture(t *testing.T, s blob.Store, filename string, body []byte) catalog.Artifact {
	t.Helper()
	object := catalog.Artifact{Filename: filename, SHA256: catalog.Digest(body), Size: int64(len(body))}
	if err := s.Put(t.Context(), object.SHA256, bytes.NewReader(body), object.Size); err != nil {
		t.Fatal(err)
	}
	return object
}

func wire(t *testing.T, f fixture) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Export(t.Context(), &out, f.source, f.manifest, f.signer); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestSignedRoundTripPreservesReleasesAndBytes(t *testing.T) {
	f := setup(t)
	data := wire(t, f)
	reordered := f
	reordered.manifest = f.manifest.normalize()
	slices.Reverse(reordered.manifest.Namespaces)
	slices.Reverse(reordered.manifest.Releases)
	slices.Reverse(reordered.manifest.InstallSet.Targets)
	if !bytes.Equal(data, wire(t, reordered)) {
		t.Fatal("signed wire format depends on caller input order")
	}

	verified, err := Verify(t.Context(), bytes.NewReader(data), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := f.manifest.ReleaseIDs()
	id, keyDigest := verified.VerifiedSigner()
	if id != f.signer.KeyID || keyDigest != catalog.Digest(f.trust.Keys[f.signer.KeyID]) {
		t.Fatalf("verification did not retain the independently authorized signer: %s %s", id, keyDigest)
	}
	if !reflect.DeepEqual(verified.ReleaseIDs(), wantIDs) {
		t.Fatalf("got releases %v, want %v", verified.ReleaseIDs(), wantIDs)
	}

	destination := newStorage(t)
	imported, err := Import(t.Context(), bytes.NewReader(data), destination, f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(verified, imported) {
		t.Fatalf("verification and import returned different manifests")
	}
	for _, r := range imported.Releases {
		digest := r.Manifest.Archive.SHA256
		original := readBlob(t, f.source, digest)
		moved := readBlob(t, destination, digest)
		if len(moved) != int(r.Manifest.Archive.Size) || !bytes.Equal(original, moved) {
			t.Fatalf("incorrect native archive for %s", r.ID)
		}
	}
}

func readBlob(t *testing.T, store blob.Store, digest string) []byte {
	t.Helper()
	r, err := store.Open(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRejectUnauthenticatedOrStaleTransferBeforeWriting(t *testing.T) {
	f := setup(t)
	archive := wire(t, f)
	newerCheckpoint := f.manifest.Checkpoint
	newerCheckpoint.Epoch++
	newerCheckpoint.RevokedRelease = []string{f.root.ID}
	newerDigest, err := CheckpointDigest(newerCheckpoint)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		more func(*Trust)
		want error
	}{
		{"wrong registry", func(v *Trust) { v.Registry = "other-registry" }, ErrTrust},
		{"wrong namespace scope", func(v *Trust) { v.Scope = "outside" }, ErrTrust},
		{"wrong hostname", func(v *Trust) { v.Origin = "other.example.com" }, ErrTrust},
		{"unknown key", func(v *Trust) { v.Keys = map[string]ed25519.PublicKey{} }, ErrTrust},
		{"substituted key", func(v *Trust) { v.Keys = map[string]ed25519.PublicKey{"origin-01": wrongKey} }, ErrTrust},
		{"checkpoint omitted", func(v *Trust) { v.CheckpointSHA256 = "" }, ErrTrust},
		{"clock omitted", func(v *Trust) { v.Now = time.Time{} }, ErrTrust},
		{"future checkpoint", func(v *Trust) { v.Now = f.manifest.Checkpoint.IssuedAt.Add(-time.Second) }, ErrCheckpoint},
		{"lease expiry boundary", func(v *Trust) { v.Now = f.manifest.Checkpoint.ExpiresAt }, ErrCheckpoint},
		{"separate denial checkpoint", func(v *Trust) { v.CheckpointSHA256 = newerDigest }, ErrCheckpoint},
		{"local rollback floor", func(v *Trust) { v.MinimumEpoch++ }, ErrCheckpoint},
		{"operator age ceiling", func(v *Trust) { v.MaxPolicyAge = time.Minute }, ErrCheckpoint},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pin := f.trust
			c.more(&pin)
			dst := &recordingStore{Store: newStorage(t)}
			got, err := Import(t.Context(), bytes.NewReader(archive), dst, pin)
			if !errors.Is(err, c.want) || got.Registry != "" || dst.writes != 0 {
				t.Fatalf("got %v, manifest verified=%t, writes=%d", err, got.Registry != "", dst.writes)
			}
		})
	}
}

type recordingStore struct {
	blob.Store
	writes int
}

func (s *recordingStore) Put(ctx context.Context, digest string, data io.Reader, n int64) error {
	s.writes++
	return s.Store.Put(ctx, digest, data, n)
}

func TestRejectTamperedAndIncompleteWireArchives(t *testing.T) {
	f := setup(t)
	good := wire(t, f)
	root := readBlob(t, f.source, f.root.Manifest.Archive.SHA256)
	offset := bytes.Index(good, root)
	if offset < 0 {
		t.Fatal("root archive not found")
	}
	rawManifest, err := json.Marshal(f.manifest.normalize())
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(dst int) []byte {
		data := slices.Clone(good)
		data[dst] ^= 1
		return data
	}
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"changed manifest", mutate(tarBlockSize + 14), ErrTrust},
		{"changed native archive", mutate(offset + 17), ErrBlob},
		{"nonzero padding", mutate(tarBlockSize + len(rawManifest)), ErrFormat},
		{"noncanonical header", mutate(99), ErrFormat},
		{"truncated end marker", good[:len(good)-tarBlockSize], ErrFormat},
		{"truncated object", good[:offset+64], ErrBlob},
		{"junk after end", append(slices.Clone(good), byte('x')), ErrFormat},
		{"extra zero block", append(slices.Clone(good), make([]byte, tarBlockSize)...), ErrFormat},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Verify(t.Context(), bytes.NewReader(c.data), f.trust)
			if !errors.Is(err, c.want) || got.Registry != "" {
				t.Fatalf("got %v, manifest verified=%t", err, got.Registry != "")
			}
		})
	}
}

func TestSignedCheckpointCannotAdmitRevokedOrFutureRelease(t *testing.T) {
	f := setup(t)
	f.manifest.Checkpoint.RevokedRelease = []string{f.root.ID}
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("revoked export: %v", err)
	}
	f.manifest.Checkpoint.RevokedRelease = nil
	f.manifest.Releases[0].PublishedAt = f.manifest.Checkpoint.IssuedAt.Add(time.Nanosecond)
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrFormat) {
		t.Fatalf("future export: %v", err)
	}
}

func TestRecomputeContractFromExactArchive(t *testing.T) {
	f := setup(t)
	claimed := f.root.Manifest
	// An archive with a child dependency cannot borrow an unrelated
	// contract, even if an authorized signer describes the wrong tree.
	claimed.Contract = f.child.Manifest.Contract
	f.manifest.Releases = []catalog.Release{release(t, claimed)}
	got := uncheckedWire(t, f)
	result, err := Verify(t.Context(), bytes.NewReader(got), f.trust)
	if !errors.Is(err, ErrClosure) || result.Registry != "" {
		t.Fatalf("got %v, manifest verified=%t", err, result.Registry != "")
	}
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) {
		t.Fatalf("invalid source contract export: %v", err)
	}
}

func uncheckedWire(t *testing.T, f fixture) []byte {
	t.Helper()
	m := f.manifest.normalize()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := json.Marshal(signatureRecord{f.signer.KeyID, ed25519.Sign(f.signer.PrivateKey, signable(raw))})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	if err := writeRecord(tw, manifestName, raw); err != nil {
		t.Fatal(err)
	}
	if err := writeRecord(tw, signatureName, sig); err != nil {
		t.Fatal(err)
	}
	for _, r := range m.Releases {
		for _, a := range r.Manifest.Artifacts() {
			if err := writeRecord(tw, "blobs/"+a.SHA256, readBlob(t, f.source, a.SHA256)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestRangedExternalAndMissingChildCannotClaimClosure(t *testing.T) {
	for _, test := range []struct{ name, source, pin, want string }{
		{"range", "registry.example.com/infra/child/aws", "~> 1.0", "exact child version"},
		{"external", "registry.opentofu.org/infra/child/aws", "1.0.0", "retained registry origin"},
		{"local", "./child", "", "retained registry origin"},
		{"missing exact child", "registry.example.com/infra/child/aws", "= 1.9.9", "is absent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := setup(t)
			hcl := "module \"nested\" {\n source = " + quote(test.source) + "\n"
			if test.pin != "" {
				hcl += " version = " + quote(test.pin) + "\n"
			}
			r := module(t, f.source, "root", "1.1.0", hcl+"}\n")
			f.manifest.Releases[0] = r
			f.manifest.InstallSet.RootModules = []string{r.ID}
			if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) ||
				!strings.Contains(err.Error(), test.want) {
				t.Fatalf("wanted closure refusal %q, got %v", test.want, err)
			}
		})
	}
}

func quote(s string) string {
	body, _ := json.Marshal(s)
	return string(body)
}

func TestAdditionalCompatibleChildIsNotProjectedSilently(t *testing.T) {
	f := setup(t)
	f.manifest.Releases = append(f.manifest.Releases,
		module(t, f.source, "child", "1.2.0", `output "region" { value = "eu-west-1" }`))
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) ||
		!strings.Contains(err.Error(), "unreferenced module") {
		t.Fatalf("unexpected second child accepted: %v", err)
	}
}

func TestProviderSnapshotsRetainOriginAndTargetCoverage(t *testing.T) {
	f := setup(t)
	code := `terraform {
		required_providers {
			example = {
				source = "registry.opentofu.org/infra/example"
				version = "~> 1.0"
			}
		}
	}`
	root := module(t, f.source, "root", "1.1.0", code)
	tofu := provider(t, f.source, "registry.opentofu.org", "1.2.0", true)
	terraform := provider(t, f.source, "registry.terraform.io", "1.0.0", true)
	f.manifest.Releases = []catalog.Release{root, tofu, terraform}
	f.manifest.InstallSet.Providers = []string{tofu.ID, terraform.ID}
	moved, err := Import(t.Context(), bytes.NewReader(wire(t, f)), newStorage(t), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, r := range moved.Releases {
		if r.Manifest.Kind == catalog.Mirror {
			names[providerIdentity(moved.Origin, r.Manifest)] = r.Manifest.Version
		}
	}
	if len(names) != 2 || names["registry.opentofu.org/infra/example"] != "1.2.0" ||
		names["registry.terraform.io/infra/example"] != "1.0.0" {
		t.Fatalf("provider identity lost: %v", names)
	}

	f.manifest.Releases = []catalog.Release{root, terraform}
	f.manifest.InstallSet.Providers = []string{terraform.ID}
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) ||
		!strings.Contains(err.Error(), "needs missing provider registry.opentofu.org") {
		t.Fatalf("substitution for a different origin accepted: %v", err)
	}

	missingTarget := provider(t, f.source, "registry.opentofu.org", "1.2.0", false)
	f.manifest.Releases = []catalog.Release{root, missingTarget}
	f.manifest.InstallSet.Providers = []string{missingTarget.ID}
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) ||
		!strings.Contains(err.Error(), "no package for darwin_arm64") {
		t.Fatalf("provider without all targets accepted: %v", err)
	}

	incompatible := provider(t, f.source, "registry.opentofu.org", "2.0.0", true)
	f.manifest.Releases = []catalog.Release{root, incompatible}
	f.manifest.InstallSet.Providers = []string{incompatible.ID}
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrClosure) ||
		!strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("provider outside required range accepted: %v", err)
	}
}

func provider(t *testing.T, store blob.Store, host, releaseVersion string, portable bool) catalog.Release {
	t.Helper()
	m := catalog.Manifest{
		Address: catalog.Address{Kind: catalog.Mirror, Origin: host, Namespace: "infra", Name: "example"},
		Version: releaseVersion, Protocols: []string{"6.0"},
		Key: &catalog.SigningKey{ID: "previously verified key", Fingerprint: "previously verified fingerprint", Armor: "fixture"},
	}
	platforms := []struct{ os, arch string }{{"linux", "amd64"}}
	if portable {
		platforms = append(platforms, struct{ os, arch string }{"darwin", "arm64"})
	}
	var sums strings.Builder
	for _, p := range platforms {
		name := "terraform-provider-example_" + releaseVersion + "_" + p.os + "_" + p.arch + ".zip"
		artifact := putFixture(t, store, name, []byte("opaque native archive at "+host+"/"+name))
		m.Platforms = append(m.Platforms, catalog.Platform{OS: p.os, Arch: p.arch, Archive: artifact})
		sums.WriteString(artifact.SHA256 + "  " + name + "\n")
	}
	checks := putFixture(t, store, "example_SHA256SUMS", []byte(sums.String()))
	sig := putFixture(t, store, "example_SHA256SUMS.sig", []byte("opaque signature from the admitted release"))
	m.Checksums, m.Signature = &checks, &sig
	return release(t, m)
}

func TestCatalogueTransferCarriesHistoricEvidenceAndDeniesSubstitution(t *testing.T) {
	f := setup(t)
	now := f.manifest.Checkpoint.IssuedAt
	result := catalog.Evidence{
		Profile: "linux", Candidate: f.root.EvidenceDigest(), Lock: catalog.Digest([]byte("provider lock")),
		Fixture: catalog.Digest([]byte("test input")), Engine: "terraform", EngineVersion: "1.17.3",
		Target: "linux_amd64", Test: "validate", RunID: "job-1", Actor: "fixture-ci", Result: "pass",
		ObservedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
	}
	f.manifest.InstallSet = nil // Data transport does not assert an install-set qualification.
	f.manifest.Evidence = []ReleaseEvidence{{ReleaseID: f.root.ID, Records: []catalog.Evidence{result}}}
	verified, err := Verify(t.Context(), bytes.NewReader(wire(t, f)), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if verified.InstallSet != nil || len(verified.Evidence) != 1 || len(verified.Evidence[0].Records) != 1 ||
		!reflect.DeepEqual(verified.Evidence[0].Records[0], result) {
		t.Fatalf("incorrect historical result: %#v", verified.Evidence)
	}
	f.manifest.Evidence[0].ReleaseID = f.child.ID
	if err := Export(t.Context(), io.Discard, f.source, f.manifest, f.signer); !errors.Is(err, ErrFormat) {
		t.Fatalf("substituted evidence accepted: %v", err)
	}
}

func TestInterruptedImportCannotReturnAdmissibleManifest(t *testing.T) {
	f := setup(t)
	wireFile := wire(t, f)
	store := newStorage(t)
	dst := &interruptStore{Store: store}
	got, err := Import(t.Context(), bytes.NewReader(wireFile), dst, f.trust)
	if !errors.Is(err, ErrBlob) || got.Registry != "" || dst.calls != 2 {
		t.Fatalf("interrupted import: %v, manifest verified=%t, writes=%d", err, got.Registry != "", dst.calls)
	}
	// The first immutable blob can be replayed after interruption. Caller
	// visibility is conditional on receiving the complete manifest.
	got, err = Import(t.Context(), bytes.NewReader(wireFile), store, f.trust)
	if err != nil || got.Registry != f.trust.Registry {
		t.Fatalf("retry failed: %v, manifest verified=%t", err, got.Registry != "")
	}
	for _, r := range got.Releases {
		if len(readBlob(t, store, r.Manifest.Archive.SHA256)) != int(r.Manifest.Archive.Size) {
			t.Fatalf("retry did not transfer %s", r.ID)
		}
	}
}

type interruptStore struct {
	blob.Store
	calls int
}

func (s *interruptStore) Put(ctx context.Context, digest string, data io.Reader, n int64) error {
	s.calls++
	if s.calls == 2 {
		return errors.New("fixture interruption")
	}
	return s.Store.Put(ctx, digest, data, n)
}

func TestAdmissionTimeCanRecheckAnImportedLease(t *testing.T) {
	f := setup(t)
	m, err := Verify(t.Context(), bytes.NewReader(wire(t, f)), f.trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.trust.CheckpointValid(m.Checkpoint); err != nil {
		t.Fatal(err)
	}
	f.trust.Now = m.Checkpoint.ExpiresAt
	if err := f.trust.CheckpointValid(m.Checkpoint); !errors.Is(err, ErrCheckpoint) {
		t.Fatalf("expired after transfer: %v", err)
	}
}
