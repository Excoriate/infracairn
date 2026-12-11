package catalog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openRecoveryFixture(t *testing.T, path string) *DB {
	t.Helper()
	d, err := Open(t.Context(), "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	d.now = func() time.Time { return recoveryCutoff().Add(2 * time.Hour) }
	return d
}

func recoveryCutoff() time.Time {
	return time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
}

func activeRecovery(t *testing.T, version, contents string) Release {
	t.Helper()
	m := testModule("infra", version, contents)
	body, err := json.Marshal(m.Normalize())
	if err != nil {
		t.Fatal(err)
	}
	at := recoveryCutoff().Add(-time.Hour)
	return Release{
		ID: m.ID(), Digest: Digest(body), Manifest: m, Access: Active, CreatedAt: at,
		PublishedAt: at.Add(time.Minute), Publisher: "source-ci", NamespaceOpen: true,
	}
}

func recoveryProjection(epoch uint64, cutoff time.Time, releases ...Release) (RecoveryInput, RecoveryTrust) {
	identity := "production"
	scope := "west"
	origin := "registry.example.com"
	signerID := "policy-signer"
	signerSHA256 := Digest([]byte("public key"))
	checkpoint := Digest([]byte(cutoff.Format(time.RFC3339Nano)))
	snapshot := Digest([]byte(checkpoint + releases[0].Digest))
	input := RecoveryInput{
		State: RecoveryState{
			Sealed: true, Registry: identity, Scope: scope, Origin: origin, Epoch: epoch, CheckpointSHA256: checkpoint,
			SignerKeyID: signerID, SignerKeySHA256: signerSHA256,
			SnapshotSHA256: snapshot, Cutoff: cutoff, ExpiresAt: cutoff.Add(24 * time.Hour), InstallSet: true,
		},
		Namespaces: []Namespace{{Name: "infra", Public: true}},
		Releases:   releases,
	}
	trust := RecoveryTrust{
		Registry: identity, Scope: scope, Origin: origin, CheckpointSHA256: checkpoint, MinimumEpoch: epoch, MaxPolicyAge: 24 * time.Hour,
		KeySHA256: map[string]string{signerID: signerSHA256},
	}
	return input, trust
}

func TestRecoveryModePersistsAndSealsAllWriters(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "catalog.db")
	d := openRecoveryFixture(t, dbPath)
	ctx := t.Context()
	release := activeRecovery(t, "1.0.0", "archive one")
	input, trust := recoveryProjection(7, recoveryCutoff(), release)
	if _, err := d.CheckRecovery(ctx, trust.Origin, &trust); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("readiness without any projection: %v", err)
	}
	applied, err := d.ApplyRecovery(ctx, input, trust, "local-operator")
	if err != nil || !applied {
		t.Fatalf("first recovery: %t, %v", applied, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d = openRecoveryFixture(t, dbPath)
	t.Cleanup(func() { _ = d.Close() })
	if _, err := d.CheckRecovery(ctx, trust.Origin, nil); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("sealed data opened without an independent checkpoint: %v", err)
	}
	if _, err := d.CheckRecovery(ctx, "another.example.com", &trust); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("address migration was admitted implicitly: %v", err)
	}
	replacement := trust
	replacement.KeySHA256 = map[string]string{"new-key": Digest([]byte("new key"))}
	if _, err := d.CheckRecovery(ctx, trust.Origin, &replacement); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("served after the admitted signer was removed from independent configuration: %v", err)
	}
	replacement.KeySHA256 = map[string]string{input.State.SignerKeyID: Digest([]byte("replacement key under old ID"))}
	if _, err := d.CheckRecovery(ctx, trust.Origin, &replacement); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("served after key material changed under the admitted ID: %v", err)
	}
	state, err := d.CheckRecovery(ctx, trust.Origin, &trust)
	if err != nil || !state.Sealed || state.Epoch != trust.MinimumEpoch || state.SnapshotSHA256 != input.State.SnapshotSHA256 {
		t.Fatalf("lease lost after restart: %+v, %v", state, err)
	}
	if got, err := d.AtVersion(ctx, release.Manifest.Address, release.Manifest.Version); err != nil || got.Digest != release.Digest {
		t.Fatalf("wrong active bytes: %+v, %v", got, err)
	}
	if applied, err := d.ApplyRecovery(ctx, input, trust, "local-operator"); applied || err != nil {
		t.Fatalf("exact replay: %t, %v", applied, err)
	}
	if audit, err := d.Audit(ctx, "infra", 10); err != nil || len(audit) != 1 || audit[0].Action != "recovery.activated" {
		t.Fatalf("replay changed audit: %+v, %v", audit, err)
	}
	if err := d.ConfigureNamespace(ctx, Namespace{Name: "infra"}, "operator"); !errors.Is(err, ErrRecoverySealed) {
		t.Fatalf("sealed namespace update: %v", err)
	}
	if _, _, err := d.Stage(ctx, testModule("infra", "2.0.0", "different"), "publisher"); !errors.Is(err, ErrRecoverySealed) {
		t.Fatalf("sealed staging: %v", err)
	}
	e := Evidence{Profile: "ci", Candidate: release.EvidenceDigest(), Lock: Digest([]byte("providers")), Fixture: Digest([]byte("tests")),
		Engine: "terraform", EngineVersion: "1.17.3", Target: "linux_amd64", Test: "validate", RunID: "R", Actor: "pipeline",
		Result: "pass", ObservedAt: d.now(), ExpiresAt: d.now().Add(time.Hour)}
	if _, err := d.AddEvidence(ctx, release.ID, e); !errors.Is(err, ErrRecoverySealed) {
		t.Fatalf("sealed evidence: %v", err)
	}
	for path, mutate := range map[string]func() (Release, error){
		"promote":   func() (Release, error) { return d.Promote(ctx, release.ID, "approver", "a reason") },
		"deprecate": func() (Release, error) { return d.Deprecate(ctx, release.ID, "approver", "a reason") },
		"revoke":    func() (Release, error) { return d.Revoke(ctx, release.ID, "approver", "a reason") },
	} {
		if _, err := mutate(); !errors.Is(err, ErrRecoverySealed) {
			t.Fatalf("sealed %s: %v", path, err)
		}
	}
	d.now = func() time.Time { return input.State.ExpiresAt }
	if _, err := d.CheckRecovery(ctx, trust.Origin, &trust); !errors.Is(err, ErrRecoveryLease) {
		t.Fatalf("expired after restart: %v", err)
	}
}

func TestNewCheckpointProjectsOnlySignedEvidenceAndNamespaces(t *testing.T) {
	d := openRecoveryFixture(t, filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = d.Close() })
	ctx := t.Context()
	release := activeRecovery(t, "1.0.0", "retained archive")
	first, firstTrust := recoveryProjection(15, recoveryCutoff(), release)
	first.Namespaces = append(first.Namespaces, Namespace{Name: "other"})
	timestamp := recoveryCutoff().Add(-30 * time.Minute)
	record := Evidence{Profile: "ci", Candidate: release.EvidenceDigest(), Lock: Digest([]byte("providers")), Fixture: Digest([]byte("tests")),
		Engine: "terraform", EngineVersion: "1.17.3", Target: "linux_amd64", Test: "validate", RunID: "older-run", Actor: "pipeline",
		Result: "pass", ObservedAt: timestamp, ExpiresAt: timestamp.Add(4 * time.Hour)}
	first.Evidence = []RecoveryEvidence{{ReleaseID: release.ID, Records: []Evidence{record}}}
	if ok, err := d.ApplyRecovery(ctx, first, firstTrust, "local-operator"); err != nil || !ok {
		t.Fatalf("first projection: %t, %v", ok, err)
	}
	if got, err := d.Evidence(ctx, release.ID); err != nil || len(got) != 1 || got[0].RunID != record.RunID {
		t.Fatalf("first projection lost its evidence: %+v, %v", got, err)
	}
	if _, err := d.GetNamespace(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	next, nextTrust := recoveryProjection(16, recoveryCutoff().Add(time.Hour), release)
	next.State.SignerKeyID = "rotated-signer"
	next.State.SignerKeySHA256 = Digest([]byte("rotation key"))
	nextTrust.KeySHA256 = map[string]string{next.State.SignerKeyID: next.State.SignerKeySHA256}
	if ok, err := d.ApplyRecovery(ctx, next, nextTrust, "local-operator"); err != nil || !ok {
		t.Fatalf("key rotation and exact admission: %t, %v", ok, err)
	}
	if got, err := d.Evidence(ctx, release.ID); err != nil || len(got) != 0 {
		t.Fatalf("historical evidence leaked into the new signed projection: %+v, %v", got, err)
	}
	if _, err := d.GetNamespace(ctx, "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("namespace outside the current projection is visible: %v", err)
	}
	if _, err := d.Get(ctx, release.ID); err != nil {
		t.Fatalf("evidence projection removed the retained release: %v", err)
	}
	conflict, conflictTrust := recoveryProjection(17, recoveryCutoff().Add(90*time.Minute), release)
	substitute := record
	substitute.Result = "fail"
	conflict.Evidence = []RecoveryEvidence{{ReleaseID: release.ID, Records: []Evidence{substitute}}}
	if ok, err := d.ApplyRecovery(ctx, conflict, conflictTrust, "local-operator"); !errors.Is(err, ErrRecoveryReplay) || ok {
		t.Fatalf("evidence projection made prior record mutable: %t, %v", ok, err)
	}
}

func TestHigherEpochProjectsExactlyAndDenialsNeverReactivate(t *testing.T) {
	d := openRecoveryFixture(t, filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = d.Close() })
	ctx := t.Context()
	first := activeRecovery(t, "1.0.0", "old")
	second := activeRecovery(t, "2.0.0", "new")
	oldInput, oldTrust := recoveryProjection(10, recoveryCutoff(), first)
	newInput, newTrust := recoveryProjection(11, recoveryCutoff().Add(time.Hour), second)
	newInput.Revocations = []string{first.ID}
	if _, err := d.ApplyRecovery(ctx, oldInput, oldTrust, "local-operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckRecovery(ctx, newTrust.Origin, &newTrust); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("trusted new denial left old projection usable: %v", err)
	}
	if _, err := d.ApplyRecovery(ctx, newInput, newTrust, "local-operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckRecovery(ctx, oldTrust.Origin, &oldTrust); !errors.Is(err, ErrRecoveryTrust) {
		t.Fatalf("old pin remained usable: %v", err)
	}
	if _, err := d.Get(ctx, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("projected release still visible by ID after denial: %v", err)
	}
	if _, err := d.AtVersion(ctx, first.Manifest.Address, first.Manifest.Version); !errors.Is(err, ErrNotFound) {
		t.Fatalf("projected release still visible by version after denial: %v", err)
	}
	if listed, err := d.Versions(ctx, second.Manifest.Address, ""); err != nil || len(listed) != 1 || listed[0].ID != second.ID {
		t.Fatalf("wrong projected version list: %+v, %v", listed, err)
	}
	if visible, err := d.Browse(ctx, nil, false, "network", 10); err != nil || len(visible) != 1 || visible[0].ID != second.ID {
		t.Fatalf("wrong projected browse results: %+v, %v", visible, err)
	}
	if _, err := d.ApplyRecovery(ctx, oldInput, oldTrust, "local-operator"); !errors.Is(err, ErrRecoveryReplay) {
		t.Fatalf("old epoch reactivation: %v", err)
	}
	newer, newerTrust := recoveryProjection(12, recoveryCutoff().Add(90*time.Minute), first)
	if _, err := d.ApplyRecovery(ctx, newer, newerTrust, "local-operator"); !errors.Is(err, ErrRecoveryReplay) {
		t.Fatalf("omitting old denial reactivated release: %v", err)
	}
	if _, err := d.CheckRecovery(ctx, newTrust.Origin, &newTrust); err != nil {
		t.Fatalf("rejected recovery changed the previous lease: %v", err)
	}
}

func TestConflictingLateWriteRollsBackProjectionAndPolicy(t *testing.T) {
	d := openRecoveryFixture(t, filepath.Join(t.TempDir(), "catalog.db"))
	t.Cleanup(func() { _ = d.Close() })
	ctx := t.Context()
	old := activeRecovery(t, "1.0.0", "original archive")
	newRelease := activeRecovery(t, "2.0.0", "new archive")
	conflict := activeRecovery(t, "1.0.0", "replacement at same address")
	baseline, originalTrust := recoveryProjection(3, recoveryCutoff(), old)
	incoming, incomingTrust := recoveryProjection(4, recoveryCutoff().Add(time.Hour), newRelease, conflict)
	incoming.Namespaces[0].Public = false
	incoming.Releases[0].NamespaceOpen = false
	incoming.Releases[1].NamespaceOpen = false
	if _, err := d.ApplyRecovery(ctx, baseline, originalTrust, "local-operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ApplyRecovery(ctx, incoming, incomingTrust, "local-operator"); !errors.Is(err, ErrRecoveryReplay) {
		t.Fatalf("semantic conflict was not rejected: %v", err)
	}
	if _, err := d.CheckRecovery(ctx, originalTrust.Origin, &originalTrust); err != nil {
		t.Fatalf("failed transaction updated the lease: %v", err)
	}
	if _, err := d.Get(ctx, newRelease.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed transaction exposed partially inserted release: %v", err)
	}
	ns, err := d.GetNamespace(ctx, "infra")
	if err != nil || !ns.Public {
		t.Fatalf("failed transaction changed namespace visibility: %+v, %v", ns, err)
	}
	active, err := d.Get(ctx, old.ID)
	if err != nil || active.Digest != old.Digest {
		t.Fatalf("failed transaction removed or replaced old active bytes: %+v, %v", active, err)
	}
}

func TestOrdinaryWriteAndSealSerializeAcrossSQLiteConnections(t *testing.T) {
	location := filepath.Join(t.TempDir(), "catalog.db")
	reader := openRecoveryFixture(t, location)
	writer := openRecoveryFixture(t, location)
	t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	ctx := t.Context()
	release := activeRecovery(t, "1.0.0", "restored")
	input, trust := recoveryProjection(2, recoveryCutoff(), release)
	start := make(chan struct{})
	var group sync.WaitGroup
	var importErr, writeErr error
	group.Go(func() {
		<-start
		_, importErr = reader.ApplyRecovery(ctx, input, trust, "local-operator")
	})
	group.Go(func() {
		<-start
		writeErr = writer.ConfigureNamespace(ctx, Namespace{Name: "ordinary", Public: true}, "regular-admin")
	})
	close(start)
	group.Wait()
	switch {
	case importErr == nil && errors.Is(writeErr, ErrRecoverySealed):
		state, err := reader.CheckRecovery(ctx, trust.Origin, &trust)
		if err != nil || !state.Sealed {
			t.Fatalf("selected winner not visible: %+v %v", state, err)
		}
	case writeErr == nil && errors.Is(importErr, ErrRecoveryReplace):
		state, err := reader.CheckRecovery(ctx, trust.Origin, nil)
		if err != nil || state.Sealed {
			t.Fatalf("ordinary mode unexpectedly changed: %+v %v", state, err)
		}
	default:
		t.Fatalf("write and recovery did not serialize: write=%v recovery=%v", writeErr, importErr)
	}
}

func TestPostgresRecoveryProjection(t *testing.T) {
	dsn := os.Getenv("INFRACAIRN_TEST_RECOVERY_POSTGRES")
	if dsn == "" {
		t.Skip("set INFRACAIRN_TEST_RECOVERY_POSTGRES to a disposable empty database")
	}
	ctx := t.Context()
	db, err := Open(ctx, "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	r := activeRecovery(t, "1.0.0", "postgres archive")
	r.CreatedAt, r.PublishedAt = now.Add(-2*time.Hour), now.Add(-90*time.Minute)
	input, trust := recoveryProjection(1, now.Add(-time.Hour), r)
	applied, err := db.ApplyRecovery(ctx, input, trust, "local-operator")
	if !applied || err != nil {
		t.Fatalf("Postgres restore: %t %v", applied, err)
	}
	if err := db.ConfigureNamespace(ctx, Namespace{Name: "other"}, "publisher"); !errors.Is(err, ErrRecoverySealed) {
		t.Fatalf("Postgres normal write after restore: %v", err)
	}
	if _, err := db.AtVersion(ctx, r.Manifest.Address, r.Manifest.Version); err != nil {
		t.Fatalf("Postgres exact projection query: %v", err)
	}
}
