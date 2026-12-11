package catalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/adoption"
)

func TestDeploymentObservationsAreImmutablePrivateAndExpiring(t *testing.T) {
	db, ctx := testCatalog(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	db.now = func() time.Time { return now }
	mustNamespace(t, db, Namespace{Name: "deployments", Public: true})
	prior := publishForDeployment(t, db, testModule("deployments", "1.0.0", "previous archive"))
	live := publishForDeployment(t, db, testModule("deployments", "1.1.0", "new archive"))
	next := publishForDeployment(t, db, testModule("deployments", "1.2.0", "next archive"))
	if _, err := db.Revoke(ctx, prior.ID, "approver", "substituted"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	report, policy, key := deploymentRecordFixture(t, live, "workflow-a", now)
	priorState, err := deploymentRelease(prior, report.Target)
	if err != nil {
		t.Fatal(err)
	}
	report.Prior = &priorState.Artifact
	signed := signDeploymentFixture(t, report, policy.PrincipalID, key)
	accepted, created, err := db.RecordDeployment(ctx, signed, policy, policy.PrincipalID, "workflow-a")
	if err != nil || !created || accepted.StatementSHA256 == "" || accepted.ReplayKey == "" {
		t.Fatalf("first deployment report was not committed: %t, %v", created, err)
	}
	now = now.Add(time.Minute)
	replayed, created, err := db.RecordDeployment(ctx, signed, policy, policy.PrincipalID, "workflow-a")
	if err != nil || created || replayed.AcceptedAt != accepted.AcceptedAt || replayed.RetainUntil != accepted.RetainUntil {
		t.Fatalf("exact retry changed a committed record: %t, %v", created, err)
	}
	nextState, err := deploymentRelease(next, report.Target)
	if err != nil {
		t.Fatal(err)
	}
	changed := report
	changed.Release = nextState.Artifact
	if _, created, err := db.RecordDeployment(ctx, signDeploymentFixture(t, changed, policy.PrincipalID, key),
		policy, policy.PrincipalID, "workflow-a"); !errors.Is(err, ErrConflict) || created {
		t.Fatalf("same workflow run replaced its exact installed version: %t, %v", created, err)
	}
	approvedOther, otherPolicy, otherKey := deploymentRecordFixture(t, live, "workflow-b", now)
	_, created, err = db.RecordDeployment(ctx, signDeploymentFixture(t, approvedOther, otherPolicy.PrincipalID, otherKey),
		otherPolicy, otherPolicy.PrincipalID, "workflow-b")
	if err != nil || !created {
		t.Fatalf("second enrolled workflow could not report independently: %t, %v", created, err)
	}
	if items, err := db.DeploymentObservations(ctx, live.ID, policy.PrincipalID); err != nil || len(items) != 1 ||
		items[0].StatementSHA256 != accepted.StatementSHA256 {
		t.Fatalf("own-only scoped history contained another observer: %d records, %v", len(items), err)
	}
	if items, err := db.DeploymentObservations(ctx, live.ID, "not-a-reporter"); err != nil || len(items) != 0 {
		t.Fatalf("an unrelated principal saw deployment records: %d, %v", len(items), err)
	}
	if items, err := db.DeploymentObservations(ctx, live.ID, ""); err != nil || len(items) != 2 {
		t.Fatalf("approved review did not see two observations: %d, %v", len(items), err)
	}
	if evidence, err := db.Evidence(ctx, live.ID); err != nil || len(evidence) != 0 {
		t.Fatalf("deployment was recorded as compatibility evidence: %d, %v", len(evidence), err)
	}
	events, err := db.Audit(ctx, live.Manifest.Namespace, 20)
	if err != nil {
		t.Fatal(err)
	}
	audited := 0
	for _, event := range events {
		if event.Action == "deployment.recorded" {
			audited++
			if event.ReleaseID != live.ID || !hexDigest.MatchString(event.Reason) {
				t.Fatal("deployment audit contains values beyond the admitting statement digest")
			}
		}
	}
	if audited != 2 {
		t.Fatalf("expected one audit receipt per committed report, found %d", audited)
	}

	now = accepted.RetainUntil
	if items, err := db.DeploymentObservations(ctx, live.ID, policy.PrincipalID); err != nil || len(items) != 0 {
		t.Fatalf("expired report stayed visible: %d, %v", len(items), err)
	}
	if removed, err := db.PruneDeploymentObservations(ctx); err != nil || removed != 1 {
		t.Fatalf("TTL sweep did not physically erase exactly the expired record: %d, %v", removed, err)
	}
	if _, created, err := db.RecordDeployment(ctx, signed, policy, policy.PrincipalID, "workflow-a"); !errors.Is(err, adoption.ErrFreshness) || created {
		t.Fatalf("pruning allowed an old signed report to be accepted again: %t, %v", created, err)
	}
	if _, err := db.Revoke(ctx, live.ID, "approver", "withdrawn"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeploymentObservations(ctx, live.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deployment history stayed available for a withdrawn artifact: %v", err)
	}
}

func TestDeploymentObservationConcurrentConflictAndActiveGate(t *testing.T) {
	db, ctx := testCatalog(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	db.now = func() time.Time { return now }
	mustNamespace(t, db, Namespace{Name: "deployrace"})
	candidate := mustStage(t, db, testModule("deployrace", "1.0.0", "exact candidate bytes"))
	report, policy, key := deploymentRecordFixture(t, candidate, "workflow-c", now)
	signed := signDeploymentFixture(t, report, policy.PrincipalID, key)
	if _, created, err := db.RecordDeployment(ctx, signed, policy, policy.PrincipalID, "workflow-c"); !errors.Is(err, ErrNotFound) || created {
		t.Fatalf("authorized reporter could deploy to a candidate: %t, %v", created, err)
	}
	if _, err := db.Promote(ctx, candidate.ID, "approver", "published"); err != nil {
		t.Fatal(err)
	}
	changed := report
	changed.Result = "failed"
	attempts := []adoption.Report{signed, signDeploymentFixture(t, changed, policy.PrincipalID, key)}
	var writers sync.WaitGroup
	out := make(chan error, len(attempts))
	start := make(chan struct{})
	for _, attempt := range attempts {
		writers.Go(func() {
			<-start
			_, created, err := db.RecordDeployment(ctx, attempt, policy, policy.PrincipalID, "workflow-c")
			if err == nil && !created {
				err = errors.New("competing statement was treated as an exact retry")
			}
			out <- err
		})
	}
	close(start)
	writers.Wait()
	close(out)
	var accepted, conflicts int
	for err := range out {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected racing write result: %v", err)
		}
	}
	if accepted != 1 || conflicts != 1 {
		t.Fatalf("expected one immutable report and one conflict, found %d and %d", accepted, conflicts)
	}
}

func TestDeploymentReleaseSelectsReportedProviderPlatform(t *testing.T) {
	arm := Artifact{SHA256: Digest([]byte("arm archive"))}
	amd := Artifact{SHA256: Digest([]byte("amd archive"))}
	r := Release{
		Manifest: Manifest{
			Address:   Address{Kind: Provider, Namespace: "infra", Name: "exact"},
			Platforms: []Platform{{OS: "linux", Arch: "arm64", Archive: arm}, {OS: "linux", Arch: "amd64", Archive: amd}},
		},
		ID: Digest([]byte("coordinate and version")), Digest: Digest([]byte("manifest")), Access: Active, PublishedAt: time.Now(),
	}
	for _, spec := range []struct{ target, digest string }{{"linux_arm64", arm.SHA256}, {"linux_amd64", amd.SHA256}} {
		got, err := deploymentRelease(r, spec.target)
		if err != nil || got.ArchiveSHA256 != spec.digest || got.ManifestSHA256 != r.Digest {
			t.Fatalf("observation could select different bytes for %s: %v", spec.target, err)
		}
	}
	if _, err := deploymentRelease(r, "darwin_arm64"); !errors.Is(err, adoption.ErrBinding) {
		t.Fatalf("missing platform returned an artifact: %v", err)
	}
}

func publishForDeployment(t *testing.T, db *DB, manifest Manifest) Release {
	t.Helper()
	candidate := mustStage(t, db, manifest)
	r, err := db.Promote(t.Context(), candidate.ID, "approver", "published")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func deploymentRecordFixture(t *testing.T, release Release, principal string, observed time.Time) (adoption.Report, adoption.Policy, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("disposable workflow key " + principal))
	key := ed25519.NewKeyFromSeed(seed[:])
	policy := adoption.Policy{
		Origin: "https://registry.example.com", Namespace: release.Manifest.Namespace, Workflow: "deploy",
		PrincipalID: principal, Profile: "consumer-a", Target: "linux_amd64",
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), MaxAgeSeconds: 1800, RetentionSeconds: 3600,
	}
	known, err := deploymentRelease(release, policy.Target)
	if err != nil {
		t.Fatal(err)
	}
	return adoption.Report{
		SchemaVersion: 1, Origin: policy.Origin, Namespace: policy.Namespace, Workflow: policy.Workflow, Profile: policy.Profile,
		Target: policy.Target, Engine: "terraform", EngineVersion: "1.17.3", WorkflowRunSHA256: Digest([]byte("workflow execution 1")),
		Release: known.Artifact, LockSHA256: Digest([]byte("dependency lock")), ObservedAt: observed, Result: "deployed",
	}, policy, key
}

func signDeploymentFixture(t *testing.T, report adoption.Report, principal string, key ed25519.PrivateKey) adoption.Report {
	t.Helper()
	signed, err := adoption.Sign(report, principal, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
