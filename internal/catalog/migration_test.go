package catalog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/migrate"
)

func TestMigrationCatalogCutover(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.db")
	db := openMigrationCatalog(t, "sqlite", path)
	runMigrationCutover(t, db, "sqlite", path)
}

func TestPostgresMigrationCatalogCutover(t *testing.T) {
	dsn := os.Getenv("INFRACAIRN_MIGRATION_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("requires an empty, disposable PostgreSQL database")
	}
	db := openMigrationCatalog(t, "postgres", dsn)
	runMigrationCutover(t, db, "postgres", dsn)
}

func runMigrationCutover(t *testing.T, db *DB, driver, location string) {
	t.Helper()
	ctx := t.Context()
	sourceID, destinationID := Digest([]byte("source")), Digest([]byte("destination"))
	if err := db.BindMigrationStore(ctx, sourceID); err != nil {
		t.Fatal(err)
	}
	if err := db.BindMigrationStore(ctx, destinationID); !errors.Is(err, ErrMigrationStore) {
		t.Fatalf("startup rebound the active storage: %v", err)
	}
	oldRuntime, newRuntime := WithMigrationStore(ctx, sourceID), WithMigrationStore(ctx, destinationID)
	ns := Namespace{Name: "storage-migration"}
	if err := db.ConfigureNamespace(ctx, ns, "operator"); !errors.Is(err, ErrMigrationStore) {
		t.Fatalf("bound catalog accepted a write with no runtime ID: %v", err)
	}
	if err := db.ConfigureNamespace(oldRuntime, ns, "operator"); err != nil {
		t.Fatal(err)
	}
	oldPlan := migrationPlan(t, db, sourceID, destinationID)
	source, destination := migrationBlobStore(t), migrationBlobStore(t)
	m := testModule(ns.Name, "1.0.0", "example archive bytes")
	if err := source.Put(ctx, m.Archive.SHA256, strings.NewReader("example archive bytes"), m.Archive.Size); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.Stage(oldRuntime, m, "publisher"); err != nil {
		t.Fatal(err)
	}
	plan := migrationPlan(t, db, sourceID, destinationID)
	if oldPlan.Generation == plan.Generation || len(plan.Objects) != 1 {
		t.Fatalf("new release was not captured: before %+v, after %+v", oldPlan, plan)
	}
	second := openMigrationCatalog(t, driver, location)
	frozen := freezeAfterMigrationWriter(t, db, second, oldRuntime, ns.Name, sourceID, destinationID)
	finalPlan := migrationPlan(t, db, sourceID, destinationID)
	if finalPlan.Generation == plan.Generation || !slices.Equal(finalPlan.Objects, plan.Objects) {
		t.Fatalf("freeze did not observe the admitted writer: before %+v, after %+v", plan, finalPlan)
	}
	plan = finalPlan
	// An independent database connection reads the persisted fence, including
	// after a publisher was admitted and committed while freeze was waiting.
	if state, err := second.FreezeMigration(ctx, sourceID, destinationID, "operator"); err != nil || state != frozen {
		t.Fatalf("lost or replaced fence after reopening catalog: %+v, %v", state, err)
	}
	if _, err := db.FreezeMigration(ctx, sourceID, Digest([]byte("third store")), "operator"); !errors.Is(err, ErrMigrationFrozen) {
		t.Fatalf("overlapping freeze was admitted: %v", err)
	}
	if err := second.CheckMigrationStore(oldRuntime); err != nil {
		t.Fatalf("freeze interrupted eligible reads on the source: %v", err)
	}
	if _, _, err := second.Stage(oldRuntime, testModule(ns.Name, "2.0.0", "new bytes"), "publisher"); !errors.Is(err, ErrMigrationFrozen) {
		t.Fatalf("freeze left ordinary publication open: %v", err)
	}
	if _, err := second.Promote(oldRuntime, m.ID(), "reviewer", "approved"); !errors.Is(err, ErrMigrationFrozen) {
		t.Fatalf("freeze left approvals open: %v", err)
	}
	if _, err := second.CutoverMigration(ctx, frozen.FenceID, oldPlan, nil, "operator"); !errors.Is(err, migrate.ErrInventoryChanged) {
		t.Fatalf("stale plan was able to cut over: %v", err)
	}
	authority := func(ctx context.Context) (migrate.FrozenInventory, error) {
		return second.MigrationFrozenInventory(ctx, frozen.FenceID, nil)
	}
	if _, err := migrate.VerifyFrozen(ctx, plan, destination, authority); !errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("verification accepted an empty destination: %v", err)
	}
	if report, err := migrate.Copy(ctx, plan, source, destination); err != nil || report.Verified != 1 {
		t.Fatalf("transfer: %+v, %v", report, err)
	}
	if report, err := migrate.VerifyFrozen(ctx, plan, destination, authority); err != nil || report.Fence != frozen.FenceID {
		t.Fatalf("destination verification: %+v, %v", report, err)
	}
	active, err := second.CutoverMigration(ctx, frozen.FenceID, plan, nil, "operator")
	if err != nil || active.ActiveStoreID != destinationID || active.FenceID != frozen.FenceID {
		t.Fatalf("cutover lost transaction state or opened the fence: %+v, %v", active, err)
	}
	if err := db.CheckMigrationStore(oldRuntime); !errors.Is(err, ErrMigrationStore) {
		t.Fatalf("stale source runtime passed active store check: %v", err)
	}
	if err := db.CheckMigrationStore(newRuntime); err != nil {
		t.Fatalf("verified destination could not serve while frozen: %v", err)
	}
	if err := db.ConfigureNamespace(newRuntime, ns, "operator"); !errors.Is(err, ErrMigrationFrozen) {
		t.Fatalf("cutover enabled destination writes before thaw: %v", err)
	}
	if _, err := db.ThawMigration(ctx, active.FenceID, sourceID, "operator"); !errors.Is(err, ErrMigrationStore) {
		t.Fatalf("thaw accepted an obsolete active backend: %v", err)
	}
	if _, err := migrate.VerifyFrozen(ctx, plan, source, authority); err != nil {
		t.Fatal(err)
	}
	back, err := db.RollbackMigration(ctx, frozen.FenceID, plan, nil, "operator")
	if err != nil || back != frozen {
		t.Fatalf("could not restore the checked source within the same fence: %+v, %v", back, err)
	}
	if _, err := migrate.VerifyFrozen(ctx, plan, destination, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CutoverMigration(ctx, frozen.FenceID, plan, nil, "operator"); err != nil {
		t.Fatal(err)
	}
	if state, err := db.ThawMigration(ctx, frozen.FenceID, destinationID, "operator"); err != nil || state != (MigrationState{ActiveStoreID: destinationID}) {
		t.Fatalf("thaw: %+v, %v", state, err)
	}
	if _, _, err := second.Stage(oldRuntime, testModule(ns.Name, "2.0.0", "old writer"), "publisher"); !errors.Is(err, ErrMigrationStore) {
		t.Fatalf("stale source writer was accepted after thaw: %v", err)
	}
	if release, _, err := second.Stage(newRuntime, testModule(ns.Name, "2.0.0", "destination writer"), "publisher"); err != nil || release.Access != Candidate {
		t.Fatalf("current writer was refused after thaw: %+v, %v", release, err)
	}
	if _, err := second.RollbackMigration(ctx, frozen.FenceID, plan, nil, "operator"); !errors.Is(err, ErrMigrationFence) {
		t.Fatalf("closed fence permitted rollback after new writes: %v", err)
	}
	newFence, err := db.FreezeMigration(ctx, destinationID, sourceID, "operator")
	if err != nil || newFence.FenceID == frozen.FenceID {
		t.Fatalf("reverse migration reused the old fence: %+v, %v", newFence, err)
	}
	if _, err := second.ThawMigration(ctx, frozen.FenceID, destinationID, "operator"); !errors.Is(err, ErrMigrationFence) {
		t.Fatalf("stale completion ended a new fence: %v", err)
	}
}

func freezeAfterMigrationWriter(t *testing.T, writer, operator *DB, runtime context.Context, namespace, sourceID, destinationID string) MigrationState {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := writer.sql.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := guardCatalogWrite(runtime, tx); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE namespaces SET public=TRUE WHERE name=$1`, namespace); err != nil {
		t.Fatal(err)
	}
	if err := writer.event(ctx, tx, namespace, "", "operator", "namespace.configured", ""); err != nil {
		t.Fatal(err)
	}
	type result struct {
		state MigrationState
		err   error
	}
	started := make(chan struct{})
	outcome := make(chan result, 1)
	go func() {
		close(started)
		state, err := operator.FreezeMigration(ctx, sourceID, destinationID, "operator")
		outcome <- result{state, err}
	}()
	<-started
	select {
	case got := <-outcome:
		t.Fatalf("freeze returned while an admitted writer held the lock: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-outcome:
		if got.err != nil || got.state.FenceID == "" || got.state.ActiveStoreID != sourceID {
			t.Fatalf("freeze after the admitted writer committed: %+v", got)
		}
		return got.state
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return MigrationState{}
	}
}

func TestMigrationInventoryIncludesHistoryAndSignedProviderObjects(t *testing.T) {
	db := openMigrationCatalog(t, "sqlite", filepath.Join(t.TempDir(), "catalog.db"))
	ctx := t.Context()
	ns := Namespace{Name: "history"}
	if err := db.ConfigureNamespace(ctx, ns, "operator"); err != nil {
		t.Fatal(err)
	}
	for i, m := range []Manifest{
		testModule(ns.Name, "1.0.0", "revoked module"),
		testModule(ns.Name, "2.0.0", "candidate module"),
		testModule(ns.Name, "2.0.1", "candidate module"),
		{
			Address:   Address{Kind: Mirror, Namespace: ns.Name, Name: "example", Origin: "upstream.example.com"},
			Version:   "1.0.0",
			Protocols: []string{"5.0"},
			Platforms: []Platform{
				{OS: "linux", Arch: "amd64", Archive: migrationArtifact("provider_linux_amd64.zip", "linux package")},
				{OS: "darwin", Arch: "arm64", Archive: migrationArtifact("provider_darwin_arm64.zip", "darwin package")},
			},
			Key:       &SigningKey{ID: "fixture-id", Fingerprint: "fixture-fingerprint"},
			Checksums: artifactPointer(migrationArtifact("checksums", "checksum bytes")),
			Signature: artifactPointer(migrationArtifact("checksums.sig", "signature bytes")),
		},
	} {
		release, _, err := db.Stage(ctx, m, "publisher")
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 || m.Kind == Mirror {
			if _, err := db.Promote(ctx, release.ID, "operator", "reviewed"); err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			if _, err := db.Revoke(ctx, release.ID, "operator", "archived test release"); err != nil {
				t.Fatal(err)
			}
		}
	}
	plain, err := db.MigrationSnapshot(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	probe := migrationObject("readiness sentinel")
	withProbe, err := db.MigrationSnapshot(ctx, &probe)
	if err != nil {
		t.Fatal(err)
	}
	expected := []migrate.Object{migrationObject("revoked module"), migrationObject("candidate module"), migrationObject("linux package"),
		migrationObject("darwin package"), migrationObject("checksum bytes"), migrationObject("signature bytes"), probe}
	slices.SortFunc(expected, func(a, b migrate.Object) int { return strings.Compare(a.Digest, b.Digest) })
	if !reflect.DeepEqual(withProbe.Objects, expected) || plain.Generation != withProbe.Generation || len(withProbe.Objects) != len(plain.Objects)+1 {
		t.Fatalf("wrong history/signature/sentinel inventory: %+v, without sentinel %+v", withProbe, plain)
	}
	if again, err := db.MigrationSnapshot(ctx, &probe); err != nil || !reflect.DeepEqual(again, withProbe) {
		t.Fatalf("equivalent snapshot changed: %+v, %v", again, err)
	}
	if err := db.ConfigureNamespace(ctx, Namespace{Name: ns.Name, Public: true}, "operator"); err != nil {
		t.Fatal(err)
	}
	if edited, err := db.MigrationSnapshot(ctx, &probe); err != nil || edited.Generation == withProbe.Generation || !reflect.DeepEqual(edited.Objects, expected) {
		t.Fatalf("audited policy change without new artifacts was not captured: %+v, %v", edited, err)
	}
	if _, err := db.sql.ExecContext(ctx, `UPDATE releases SET manifest='{}' WHERE id=$1`, testModule(ns.Name, "1.0.0", "revoked module").ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MigrationSnapshot(ctx, nil); !errors.Is(err, ErrMigrationInput) {
		t.Fatalf("unverified stored manifest became migration authority: %v", err)
	}
}

func TestMigrationFreezeRejectsRecoveryAdmission(t *testing.T) {
	db := openMigrationCatalog(t, "sqlite", filepath.Join(t.TempDir(), "catalog.db"))
	db.now = func() time.Time { return recoveryCutoff().Add(2 * time.Hour) }
	ctx := t.Context()
	sourceID, destID := Digest([]byte("source")), Digest([]byte("destination"))
	if err := db.BindMigrationStore(ctx, sourceID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.FreezeMigration(ctx, sourceID, destID, "operator"); err != nil {
		t.Fatal(err)
	}
	input, trust := recoveryProjection(7, recoveryCutoff(), activeRecovery(t, "1.0.0", "signed recovery bytes"))
	if applied, err := db.ApplyRecovery(WithMigrationStore(ctx, sourceID), input, trust, "operator"); applied || !errors.Is(err, ErrMigrationFrozen) {
		t.Fatalf("separate recovery writer bypassed migration freeze: %t, %v", applied, err)
	}
}

func openMigrationCatalog(t *testing.T, driver, location string) *DB {
	t.Helper()
	db, err := Open(t.Context(), driver, location)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func migrationBlobStore(t *testing.T) blob.Store {
	t.Helper()
	store, err := blob.OpenStore(t.Context(), blob.Config{Backend: "filesystem", Directory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func migrationPlan(t *testing.T, db *DB, sourceID, destID string) migrate.Plan {
	t.Helper()
	snapshot, err := db.MigrationSnapshot(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := migrate.NewPlan(sourceID, destID, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func migrationObject(body string) migrate.Object {
	return migrate.Object{Digest: Digest([]byte(body)), Size: int64(len(body))}
}

func migrationArtifact(name, body string) Artifact {
	object := migrationObject(body)
	return Artifact{Filename: name, SHA256: object.Digest, Size: object.Size}
}

func artifactPointer(artifact Artifact) *Artifact { return &artifact }
