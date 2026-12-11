package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestSignedEvidenceQualifiesOnlyExactArtifactAndPolicy(t *testing.T) {
	db, ctx := testCatalog(t)
	now := time.Date(2026, 12, 11, 12, 1, 0, 0, time.UTC)
	db.now = func() time.Time { return now }
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := EvidencePolicy{Profile: "payments", Workflow: "actions/payments", Fixture: Digest([]byte("fixture")),
		Lock: Digest([]byte("lock")), Prior: Digest([]byte("previous")), Engine: "opentofu", EngineVersion: "1.13.11",
		Target: "linux_amd64", Test: "stateful", MaxAgeSeconds: 30, PublicKey: base64.RawURLEncoding.EncodeToString(public)}
	ns := Namespace{Name: "signed", RequiredProfiles: []string{scope.Profile}, EvidencePolicies: []EvidencePolicy{scope}}
	mustNamespace(t, db, ns)
	original := mustStage(t, db, testModule(ns.Name, "1.1.0", "archive one"))
	other := mustStage(t, db, testModule(ns.Name, "1.2.0", "archive one"))
	good := Evidence{ReleaseID: original.ID, Candidate: original.EvidenceDigest(), ObservedDigest: original.EvidenceDigest(),
		Profile: scope.Profile, Workflow: scope.Workflow, Actor: "payments CI", Test: scope.Test, Lock: scope.Lock, Fixture: scope.Fixture,
		Prior: scope.Prior, Engine: scope.Engine, EngineVersion: scope.EngineVersion, Target: scope.Target,
		RunID: "actions-142", Result: "pass", ObservedAt: now, ExpiresAt: now.Add(time.Hour)}
	sign := func(e Evidence) Evidence {
		statement, err := EvidenceStatement(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, statement))
		return e
	}
	t.Run("authenticated tuple mismatches", func(t *testing.T) {
		for label, mutate := range map[string]func(*Evidence){
			"workflow": func(e *Evidence) { e.Workflow = "other workflow" },
			"artifact": func(e *Evidence) { e.ObservedDigest = Digest([]byte("wrong archive")) },
			"baseline": func(e *Evidence) { e.Prior = Digest([]byte("different baseline")) },
			"lock":     func(e *Evidence) { e.Lock = Digest([]byte("old lock")) },
			"target":   func(e *Evidence) { e.Target = "linux_arm64" },
			"engine":   func(e *Evidence) { e.EngineVersion = "1.9.1" },
			"stale":    func(e *Evidence) { e.ObservedAt = now.Add(-time.Minute) },
		} {
			e := good
			mutate(&e)
			if _, err := db.AddEvidence(ctx, original.ID, sign(e)); !errors.Is(err, ErrEvidence) {
				t.Errorf("%s: expected evidence refusal, got %v", label, err)
			}
		}
	})
	e := sign(good)
	if _, err := db.AddEvidence(ctx, other.ID, e); !errors.Is(err, ErrEvidence) {
		t.Fatalf("same-byte release can replay a different coordinate: %v", err)
	}
	e.Result = "fail"
	if _, err := db.AddEvidence(ctx, original.ID, e); !errors.Is(err, ErrEvidence) {
		t.Fatalf("modified signed result accepted: %v", err)
	}
	if _, err := db.AddEvidence(ctx, original.ID, sign(good)); err != nil {
		t.Fatalf("valid signed report rejected: %v", err)
	}
	replayed := sign(good)
	scope.Workflow = "actions/another-workflow-with-the-same-key"
	ns.EvidencePolicies = []EvidencePolicy{scope}
	mustNamespace(t, db, ns)
	replayed.Workflow = scope.Workflow
	if _, err := db.AddEvidence(ctx, original.ID, replayed); !errors.Is(err, ErrEvidence) {
		t.Fatalf("another credential replayed a report with a shared key: %v", err)
	}
	scope.Workflow = good.Workflow
	scope.EngineVersion = "1.13.12"
	ns.EvidencePolicies = []EvidencePolicy{scope}
	mustNamespace(t, db, ns)
	if _, err := db.Promote(ctx, original.ID, "approver", ""); !errors.Is(err, ErrEvidence) {
		t.Fatalf("old evidence valid after policy change: %v", err)
	}
	good.EngineVersion, good.RunID, good.ObservedAt = scope.EngineVersion, "actions-143", now.Add(time.Second)
	now = good.ObservedAt
	if _, err := db.AddEvidence(ctx, original.ID, sign(good)); err != nil {
		t.Fatal(err)
	}
	promoted, err := db.Promote(ctx, original.ID, "approver", "signed check for the current toolchain")
	if err != nil || promoted.Access != Active || promoted.Digest != original.Digest {
		t.Fatalf("promotion failed or changed bytes: %v", err)
	}
}
