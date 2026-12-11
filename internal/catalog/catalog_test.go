package catalog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testCatalog(t *testing.T) (*DB, context.Context) {
	t.Helper()
	ctx := t.Context()
	driver, location := "sqlite", filepath.Join(t.TempDir(), "catalog.db")
	if dsn := os.Getenv("INFRACAIRN_TEST_POSTGRES"); dsn != "" {
		driver, location = "postgres", dsn
	}
	db, err := Open(ctx, driver, location)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, ctx
}

func testModule(ns, releaseVersion, contents string) Manifest {
	return Manifest{
		Address: Address{Kind: Module, Namespace: ns, Name: "network", System: "aws"},
		Version: releaseVersion,
		Archive: &Artifact{Filename: "network.zip", SHA256: Digest([]byte(contents)), Size: int64(len(contents))},
		Title:   "Private network",
	}
}

func mustNamespace(t *testing.T, db *DB, ns Namespace) {
	t.Helper()
	if err := db.ConfigureNamespace(t.Context(), ns, "operator"); err != nil {
		t.Fatal(err)
	}
}

func mustStage(t *testing.T, db *DB, m Manifest) Release {
	t.Helper()
	r, created, err := db.Stage(t.Context(), m, "publisher")
	if !created || err != nil {
		t.Fatalf("stage %s: created=%t, err=%v", m.Version, created, err)
	}
	return r
}

func TestLifecycleQualifiedPreviewAndRevocation(t *testing.T) {
	db, ctx := testCatalog(t)
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	db.now = func() time.Time { return now }
	mustNamespace(t, db, Namespace{Name: "lifecycle", Public: true, RequiredProfiles: []string{"terraform-linux"}})
	m := testModule("lifecycle", "1.2.0", "archive one")
	r := mustStage(t, db, m)
	if r.Access != Candidate {
		t.Fatalf("new release is %s", r.Access)
	}
	if rs, err := db.Versions(ctx, m.Address, ""); err != nil || len(rs) != 0 {
		t.Fatalf("ordinary versions saw candidate: %v, %v", rs, err)
	}
	if rs, err := db.Versions(ctx, m.Address, r.ID); err != nil || len(rs) != 1 || rs[0].Digest != r.Digest {
		t.Fatalf("qualified candidate query: %v, %v", rs, err)
	}
	if _, err := db.Promote(ctx, r.ID, "approver", ""); !errors.Is(err, ErrEvidence) {
		t.Fatalf("promote without evidence: %v", err)
	}
	e := Evidence{Profile: "terraform-linux", Candidate: Digest([]byte("other bytes")),
		Lock: Digest([]byte("lock")), Fixture: Digest([]byte("fixture")), Test: "stateful",
		Engine: "terraform", EngineVersion: "1.17.3", Target: "linux_amd64", RunID: "ci-1", Actor: "consumer-ci",
		Result: "pass", ObservedAt: now, ExpiresAt: now.Add(time.Hour)}
	if _, err := db.AddEvidence(ctx, r.ID, e); !errors.Is(err, ErrEvidence) {
		t.Fatalf("wrong digest accepted: %v", err)
	}
	e.Candidate = r.EvidenceDigest()
	if created, err := db.AddEvidence(ctx, r.ID, e); !created || err != nil {
		t.Fatalf("expected evidence created, got %t and %v", created, err)
	}
	if created, err := db.AddEvidence(ctx, r.ID, e); created || err != nil {
		t.Fatalf("expected exact retry, got %t and %v", created, err)
	}
	now = now.Add(time.Hour)
	if _, err := db.Promote(ctx, r.ID, "approver", ""); !errors.Is(err, ErrEvidence) {
		t.Fatalf("stale evidence permitted approval: %v", err)
	}
	e.RunID, e.ObservedAt, e.ExpiresAt = "ci-2", now, now.Add(time.Hour)
	if _, err := db.AddEvidence(ctx, r.ID, e); err != nil {
		t.Fatal(err)
	}
	active, err := db.Promote(ctx, r.ID, "approver", "checks pass")
	if err != nil || active.Access != Active || active.Digest != r.Digest {
		t.Fatalf("active release differs from candidate: %+v, %v", active, err)
	}
	if _, err := db.Deprecate(ctx, r.ID, "approver", "new network contract"); err != nil {
		t.Fatal(err)
	}
	if versions, err := db.Versions(ctx, m.Address, ""); err != nil || len(versions) != 1 || versions[0].Annotation == "" {
		t.Fatalf("deprecation should preserve availability: %v, %v", versions, err)
	}
	if _, err := db.Revoke(ctx, r.ID, "approver", "artifact withdrawn"); err != nil {
		t.Fatal(err)
	}
	if versions, err := db.Versions(ctx, m.Address, r.ID); err != nil || len(versions) != 0 {
		t.Fatalf("revoked release was visible: %v, %v", versions, err)
	}
	if _, err := db.Promote(ctx, r.ID, "approver", "retry"); !errors.Is(err, ErrState) {
		t.Fatalf("revoked release reactivated: %v", err)
	}
	events, err := db.Audit(ctx, m.Namespace, 20)
	if err != nil || len(events) != 7 {
		t.Fatalf("expected seven committed audit events, got %d: %v", len(events), err)
	}
}

func TestCompetingReleaseWriters(t *testing.T) {
	db, ctx := testCatalog(t)
	mustNamespace(t, db, Namespace{Name: "race"})
	inputs := []Manifest{testModule("race", "3.2.1", "first"), testModule("race", "3.2.1", "second")}
	type outcome struct {
		release Release
		err     error
	}
	results := make(chan outcome, len(inputs))
	start := make(chan struct{})
	var writers sync.WaitGroup
	for _, m := range inputs {
		writers.Go(func() {
			<-start
			r, _, err := db.Stage(ctx, m, "publisher")
			results <- outcome{r, err}
		})
	}
	close(start)
	writers.Wait()
	close(results)
	wins, conflicts := 0, 0
	for result := range results {
		switch {
		case result.err == nil:
			wins++
			stored, err := db.Get(ctx, result.release.ID)
			if err != nil || stored.Digest != result.release.Digest {
				t.Fatalf("stored release differs from winning writer: %v", err)
			}
		case errors.Is(result.err, ErrConflict):
			conflicts++
		default:
			t.Fatal(result.err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("wins=%d conflicts=%d", wins, conflicts)
	}
}

func TestBrowseFiltersBeforeSearch(t *testing.T) {
	db, ctx := testCatalog(t)
	for _, ns := range []Namespace{{Name: "browse-public", Public: true}, {Name: "browse-private"}} {
		mustNamespace(t, db, ns)
		r := mustStage(t, db, testModule(ns.Name, "1.0.0", ns.Name))
		if _, err := db.Promote(ctx, r.ID, "approver", ""); err != nil {
			t.Fatal(err)
		}
	}
	for name, query := range map[string]struct {
		allow []string
		term  string
		want  int
	}{
		"anonymous":        {nil, "network", 1},
		"anonymous hidden": {nil, "browse-private", 0},
		"authorized":       {[]string{"browse-private"}, "browse-private", 1},
		"all allowed":      {[]string{"browse-private"}, "network", 2},
	} {
		t.Run(name, func(t *testing.T) {
			rows, err := db.Browse(ctx, query.allow, false, query.term, 10)
			if err != nil || len(rows) != query.want {
				t.Fatalf("search count=%d, want=%d; %v", len(rows), query.want, err)
			}
		})
	}
}

func TestEvidenceIntervals(t *testing.T) {
	now := time.Now().UTC()
	digest := Digest([]byte("fixture"))
	valid := Evidence{Profile: "ci", Candidate: digest, Lock: digest, Fixture: digest, Engine: "terraform",
		EngineVersion: "1.17.3", Target: "linux_amd64", Test: "validate", RunID: "24", Actor: "runner", Result: "pass"}
	for label, tc := range map[string]struct {
		start, end time.Duration
		valid      bool
	}{
		"valid skew": {time.Second, time.Minute, true},
		"inverted":   {50 * time.Second, 10 * time.Second, false},
		"empty":      {10 * time.Second, 10 * time.Second, false},
		"expired":    {-time.Hour, 0, false},
	} {
		t.Run(label, func(t *testing.T) {
			e := valid
			e.ObservedAt, e.ExpiresAt = now.Add(tc.start), now.Add(tc.end)
			if err := e.Validate(now); (err == nil) != tc.valid {
				t.Fatalf("valid=%t: %v", tc.valid, err)
			}
		})
	}
}

func TestNativeAddressGrammar(t *testing.T) {
	for name, tc := range map[string]struct {
		address Address
		valid   bool
	}{
		"module case is significant": {Address{Kind: Module, Namespace: "Azure", Name: "Network_Data", System: "azurerm"}, true},
		"underscore system":          {Address{Kind: Module, Namespace: "acme", Name: "network", System: "test_case"}, false},
		"terminal module separator":  {Address{Kind: Module, Namespace: "acme", Name: "network-", System: "aws"}, false},
		"uppercase module system":    {Address{Kind: Module, Namespace: "Azure", Name: "Network", System: "AzureRM"}, false},
		"relaxed provider namespace": {Address{Kind: Provider, Namespace: "my_team", Name: "fixture-beta"}, true},
		"provider underscore":        {Address{Kind: Provider, Namespace: "acme", Name: "fixture_name"}, false},
		"provider double dash":       {Address{Kind: Provider, Namespace: "acme", Name: "fixture--beta"}, false},
		"mirror underscore":          {Address{Kind: Mirror, Origin: "registry.example.com", Namespace: "acme", Name: "fixture_name"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.address.Validate()
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t for %+v: %v", tc.valid, tc.address, err)
			}
		})
	}
}
