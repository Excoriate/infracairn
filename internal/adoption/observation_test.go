package adoption

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func observationFixtures() (Report, Policy, PublishedRelease, PublishedRelease, ed25519.PrivateKey, time.Time) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x19}, ed25519.SeedSize))
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	current := PublishedRelease{
		Artifact:  testArtifact("current"),
		Namespace: "platform", Coordinate: "module//platform/network/aws", PublishedAt: now.Add(-time.Hour), Active: true,
	}
	prior := PublishedRelease{
		Artifact:  testArtifact("prior"),
		Namespace: current.Namespace, Coordinate: current.Coordinate, PublishedAt: now.Add(-24 * time.Hour),
	}
	policy := Policy{
		Origin: "https://registry.example.com", Namespace: current.Namespace, PrincipalID: "oidc:workload:preview:1234",
		Workflow: "team/deploy", Profile: "consumer-a", Target: "linux_amd64",
		PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), MaxAgeSeconds: 1800, RetentionSeconds: 86400,
	}
	report := Report{
		SchemaVersion: 1, Origin: policy.Origin, Namespace: policy.Namespace, Workflow: policy.Workflow,
		Profile: policy.Profile, Target: policy.Target, Engine: "terraform", EngineVersion: "1.17.3",
		WorkflowRunSHA256: sha256Hex([]byte("workflow run")), Release: current.Artifact, Prior: &prior.Artifact,
		LockSHA256: sha256Hex([]byte("dependency lock")), ObservedAt: now.Add(-15 * time.Minute), Result: "deployed",
	}
	return report, policy, current, prior, key, now
}

func testArtifact(witness string) Artifact {
	return Artifact{ReleaseID: sha256Hex([]byte("id:" + witness)), ManifestSHA256: sha256Hex([]byte("manifest:" + witness)),
		ArchiveSHA256: sha256Hex([]byte("archive:" + witness))}
}

func TestDeploymentStatementCanonicalAndBoundToPrincipal(t *testing.T) {
	report, policy, current, prior, key, now := observationFixtures()
	signed := mustSign(t, report, policy.PrincipalID, key)
	local := report
	local.ObservedAt = report.ObservedAt.In(time.FixedZone("operator-clock", 2*60*60))
	if got := mustSign(t, local, policy.PrincipalID, key); got.Signature != signed.Signature || !got.ObservedAt.Equal(report.ObservedAt) {
		t.Fatal("timezone spelling changed the normalized signed observation")
	}
	wire, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeReport(bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := Verify(decoded, policy, policy.PrincipalID, current, &prior, now)
	if err != nil || receipt.RetainUntil != report.ObservedAt.Add(24*time.Hour) || receipt.AcceptedAt != now ||
		receipt.StatementSHA256 == "" || receipt.SignerSHA256 == "" || receipt.ReplayKey == "" {
		t.Fatalf("receipt did not preserve source and acceptance time: %v", err)
	}
	if receipt.Report.Prior == decoded.Prior {
		t.Fatal("the verified statement aliases caller-controlled prior metadata")
	}

	other := policy
	other.PrincipalID = "another-workflow-credential"
	if _, err := Verify(decoded, other, other.PrincipalID, current, &prior, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("a second enrolled credential could replay the first credential's signed report: %v", err)
	}
	payload, err := Statement(signed, policy.PrincipalID)
	if err != nil || !bytes.HasPrefix(payload, []byte(statementDomain+`{"principal_id":"oidc:workload:preview:1234","schema_version":1,`)) ||
		bytes.Contains(payload, []byte(`"signature"`)) {
		t.Fatal("deployment signing preimage changed domain, identity or detached signature handling")
	}
}

func TestDeploymentReportDoesNotAdmitForeignArtifactsOrStaleClaims(t *testing.T) {
	report, policy, current, prior, key, now := observationFixtures()
	signed := mustSign(t, report, policy.PrincipalID, key)
	for _, spec := range []struct {
		name string
		edit func(*Report, *Policy, *PublishedRelease, *PublishedRelease, *time.Time)
		want error
	}{
		{"wrong origin", func(r *Report, _ *Policy, _, _ *PublishedRelease, _ *time.Time) {
			r.Origin = "https://different.example.com"
		}, ErrTrust},
		{"target not enrolled", func(r *Report, _ *Policy, _, _ *PublishedRelease, _ *time.Time) { r.Target = "linux_arm64" }, ErrTrust},
		{"same coordinate but different archive", func(_ *Report, _ *Policy, c, _ *PublishedRelease, _ *time.Time) {
			c.ArchiveSHA256 = testArtifact("different").ArchiveSHA256
		}, ErrBinding},
		{"live artifact not published at report time", func(r *Report, _ *Policy, c, _ *PublishedRelease, _ *time.Time) {
			c.PublishedAt = r.ObservedAt.Add(time.Nanosecond)
		}, ErrBinding},
		{"nonactive release", func(_ *Report, _ *Policy, c, _ *PublishedRelease, _ *time.Time) { c.Active = false }, ErrBinding},
		{"foreign prior coordinate", func(_ *Report, _ *Policy, _, p *PublishedRelease, _ *time.Time) { p.Coordinate = "different" }, ErrBinding},
		{"unpublished prior", func(_ *Report, _ *Policy, _, p *PublishedRelease, _ *time.Time) { p.PublishedAt = time.Time{} }, ErrBinding},
		{"stale at exact boundary", func(r *Report, p *Policy, _, _ *PublishedRelease, n *time.Time) {
			*n = r.ObservedAt.Add(time.Duration(p.MaxAgeSeconds) * time.Second)
		}, ErrFreshness},
		{"future installation", func(r *Report, _ *Policy, _, _ *PublishedRelease, n *time.Time) {
			*n = r.ObservedAt.Add(-time.Nanosecond)
		}, ErrFreshness},
		{"changed result without a matching signature", func(r *Report, _ *Policy, _, _ *PublishedRelease, _ *time.Time) { r.Result = "failed" }, ErrSignature},
		{"retention shorter than intake", func(_ *Report, p *Policy, _, _ *PublishedRelease, _ *time.Time) { p.RetentionSeconds = 1 }, ErrTrust},
	} {
		t.Run(spec.name, func(t *testing.T) {
			r, p, c, b, observed := signed, policy, current, prior, now
			spec.edit(&r, &p, &c, &b, &observed)
			got, err := Verify(r, p, p.PrincipalID, c, &b, observed)
			if !errors.Is(err, spec.want) || got.StatementSHA256 != "" {
				t.Fatalf("Verify returned %v, want %v", err, spec.want)
			}
		})
	}
}

func TestDeploymentRunIdentitySeparatesPackagesButPreventsVersionRewrite(t *testing.T) {
	report, policy, current, _, key, now := observationFixtures()
	report.Prior = nil
	first, err := Verify(mustSign(t, report, policy.PrincipalID, key), policy, policy.PrincipalID, current, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	current.Artifact = testArtifact("new version")
	report.Release = current.Artifact
	changedReport := mustSign(t, report, policy.PrincipalID, key)
	next, err := Verify(changedReport, policy, policy.PrincipalID, current, nil, now)
	if err != nil || next.ReplayKey != first.ReplayKey || next.StatementSHA256 == first.StatementSHA256 {
		t.Fatalf("a changed version in the same run must conflict with the original statement: %v", err)
	}
	current.Coordinate = "module//platform/different/aws"
	other, err := Verify(changedReport, policy, policy.PrincipalID, current, nil, now)
	if err != nil || other.ReplayKey == first.ReplayKey {
		t.Fatalf("distinct packages must allow the same run: %v", err)
	}
}

func TestDecodeDeploymentReportRejectsAnythingOutsideExactSchema(t *testing.T) {
	report, policy, _, _, key, _ := observationFixtures()
	signed := mustSign(t, report, policy.PrincipalID, key)
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, input := range []string{
		body[:len(body)-1] + `,"plan":{}}`,
		body[:len(body)-1] + `,"actor":"self-supplied"}`,
		body[:len(body)-1] + `,"namespace":"other"}`,
		strings.Replace(body, `"namespace"`, `"Namespace"`, 1),
		strings.Replace(body, `"release":{"release_id"`, `"release":{"environment":{"secret":"fixture"},"release_id"`, 1),
		strings.Replace(body, `"release":{"release_id"`, `"release":{"archive_sha256":"duplicate","release_id"`, 1),
		body + "{}",
		"null",
		body + strings.Repeat(" ", MaxReportBytes),
		"\xff" + body,
	} {
		got, err := DecodeReport(strings.NewReader(input))
		if !errors.Is(err, ErrFormat) || got.Release.ReleaseID != "" {
			t.Fatalf("unexpected accept of a disallowed JSON shape: %v", err)
		}
	}
	unsigned, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeReport(bytes.NewReader(unsigned))
	if err != nil || decoded.Signature != "" {
		t.Fatalf("could not load an unsigned summary for a local signer: %v", err)
	}
}

func mustSign(t *testing.T, report Report, principalID string, key ed25519.PrivateKey) Report {
	t.Helper()
	signed, err := Sign(report, principalID, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
