package vcs

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

var (
	testBinding = Binding{
		InstallationID: 11, RepositoryID: 21, Repository: "owner/infra", TagPrefix: "network/v",
		ModulePath: "modules/network", Namespace: "platform", Name: "network", System: "aws",
	}
	testSecret    = []byte(strings.Repeat("x", 40))
	testSHA       = strings.Repeat("a", 40)
	testSHA2      = strings.Repeat("b", 40)
	testDelivery  = "2c0fef6b-0e61-4d81-87e0-aecd41e45661"
	testDelivery2 = "a0252c22-21d5-489d-a103-4fc6e5ce11bb"
)

type fakeSource struct {
	calls   int
	commit  string
	archive []byte
	err     error
}

func (f *fakeSource) Archive(_ context.Context, _ Binding, _, _ string) (string, io.ReadCloser, error) {
	f.calls++
	if f.err != nil {
		return "", nil, f.err
	}
	return f.commit, io.NopCloser(bytes.NewReader(f.archive)), nil
}

func repositoryFixture(t *testing.T, module string) []byte {
	t.Helper()
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	for name, content := range map[string]string{
		"owner-infra-abcdef/modules/network/main.tf":           module,
		"owner-infra-abcdef/modules/network/README.md":         "# Network module\n",
		"owner-infra-abcdef/modules/network/internal/main.tf":  `variable "value" { type = string }`,
		"owner-infra-abcdef/modules/network-other/PRIVATE.txt": "Sibling content must never enter the module artifact.",
	} {
		file, err := archive.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func newFixture(t *testing.T) (Config, *fakeSource, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.db")
	catalogDB, err := catalog.Open(ctx, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { catalogDB.Close() })
	if err := catalogDB.ConfigureNamespace(ctx, catalog.Namespace{Name: "platform"}, "operator"); err != nil {
		t.Fatal(err)
	}
	queue, err := OpenQueue(ctx, "sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { queue.Close() })
	store, err := blob.OpenStore(ctx, blob.Config{Directory: filepath.Join(dir, "objects")})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeSource{commit: testSHA, archive: repositoryFixture(t, `variable "subnet" { type = string }`)}
	return Config{Queue: queue, Bindings: []Binding{testBinding}, WebhookSecret: testSecret,
		Catalog: catalogDB, Blobs: store, Source: fake, UploadDir: dir}, fake, path
}

func newService(t *testing.T, config Config) *Service {
	t.Helper()
	service, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func eventFixture(ref, after string, installation int64) pushEvent {
	event := pushEvent{Ref: ref, Created: true, Before: emptySHA, After: after}
	event.Installation.ID = installation
	event.Repository.ID = testBinding.RepositoryID
	event.Repository.FullName = testBinding.Repository
	return event
}

func deliver(t *testing.T, s *Service, event pushEvent, delivery string, accepted bool, code int) []string {
	t.Helper()
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, testSecret)
	mac.Write(data)
	signature := hex.EncodeToString(mac.Sum(nil))
	if !accepted {
		data = append(data, ' ')
	}
	req := httptest.NewRequest(http.MethodPost, "/hooks/github", bytes.NewReader(data))
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-GitHub-Delivery", delivery)
	req.Header.Set("X-Hub-Signature-256", "sha256="+signature)
	w := httptest.NewRecorder()
	s.Webhook(w, req)
	if w.Code != code {
		t.Fatalf("delivery returned %d, want %d", w.Code, code)
	}
	if code != http.StatusAccepted {
		return nil
	}
	var result struct{ Jobs []string }
	if err := json.NewDecoder(w.Body).Decode(&result); err != nil || len(result.Jobs) != 1 {
		t.Fatalf("expected one queued job: %v", err)
	}
	return result.Jobs
}

func runJob(t *testing.T, s *Service, id, state, reason string) Job {
	t.Helper()
	ctx := context.Background()
	processed, err := s.runOne(ctx)
	if err != nil || !processed {
		t.Fatalf("worker did not advance: %v", err)
	}
	job, err := s.Status(ctx, id)
	if err != nil || job.State != state || job.Reason != reason {
		t.Fatalf("job state=%q reason=%q, want %q/%q; %v", job.State, job.Reason, state, reason, err)
	}
	return job
}

func TestSignedTagDeliveryStagesBoundModuleAfterRestart(t *testing.T) {
	ctx := context.Background()
	config, source, pendingDB := newFixture(t)
	service := newService(t, config)
	push := eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID)
	deliver(t, service, push, testDelivery, false, 401)
	deliver(t, service, eventFixture(push.Ref, testSHA, 9999), testDelivery, true, 204)
	forced := push
	forced.Forced = true
	deliver(t, service, forced, testDelivery, true, 204)
	id := deliver(t, service, push, testDelivery, true, 202)[0]
	if replay := deliver(t, service, push, testDelivery2, true, 202)[0]; id != replay {
		t.Fatal("delivery header replay changed the immutable job ID")
	}
	if _, err := config.Catalog.AtVersion(ctx, testBinding.address(), "1.2.3"); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatal("an accepted webhook staged before the worker")
	}
	if err := config.Queue.Close(); err != nil {
		t.Fatal(err)
	}
	config.Queue, _ = OpenQueue(ctx, "sqlite", pendingDB)
	if config.Queue == nil {
		t.Fatal("reopen queue")
	}
	defer config.Queue.Close()
	service = newService(t, config)
	job := runJob(t, service, id, "staged", "")
	release, err := config.Catalog.Get(ctx, job.ReleaseID)
	if err != nil || release.Access != catalog.Candidate || release.Manifest.Commit != testSHA ||
		job.ManifestHash != release.Digest || release.Manifest.Repository != "https://github.com/owner/infra/tree/"+testSHA+"/modules/network" ||
		release.Publisher != "github-app:11:21" {
		t.Fatalf("invalid release checkpoint: %v", err)
	}
	read, err := config.Blobs.Open(ctx, release.Manifest.Archive.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := io.ReadAll(read)
	read.Close()
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(archive.File))
	for _, file := range archive.File {
		names = append(names, file.Name)
	}
	if strings.Join(names, ",") != "README.md,internal/main.tf,main.tf" {
		t.Fatalf("unexpected artifact members %v", names)
	}
	if source.calls != 1 {
		t.Fatalf("expected one immutable source read, got %d", source.calls)
	}
	events, err := config.Catalog.Audit(ctx, "platform", 20)
	if err != nil {
		t.Fatal(err)
	}
	staged := 0
	for _, event := range events {
		if event.Action == "release.staged" {
			staged++
		}
	}
	if staged != 1 {
		t.Fatalf("expected a single stage event, got %d", staged)
	}
}

func TestInterruptedStageReconcilesExactCatalogManifest(t *testing.T) {
	ctx := context.Background()
	config, source, _ := newFixture(t)
	service := newService(t, config)
	now := time.Now().UTC()
	service.now = func() time.Time { return now }
	id := deliver(t, service, eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID), testDelivery, true, 202)[0]
	claimed, err := config.Queue.claim(ctx, now)
	if err != nil || claimed.ID != id {
		t.Fatalf("claim interrupted job: %v", err)
	}
	// The catalog commits, then the worker disappears before it updates queue state.
	if err := service.reconcile(ctx, claimed); err != nil {
		t.Fatal(err)
	}
	source.err = ErrTagChanged
	now = now.Add(jobLease + time.Second)
	job := runJob(t, service, id, "staged", "")
	if job.Attempt != 2 || source.calls != 1 {
		t.Fatalf("readback retried remote work: attempt=%d calls=%d", job.Attempt, source.calls)
	}
}

func TestChangedBindingOrEscapingLocalModuleNeverStages(t *testing.T) {
	ctx := context.Background()
	config, source, _ := newFixture(t)
	service := newService(t, config)
	id := deliver(t, service, eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID), testDelivery, true, 202)[0]
	config.Bindings[0].ModulePath = "modules/replacement"
	rebound := newService(t, config)
	runJob(t, rebound, id, "failed", "github_binding_changed")
	if source.calls != 0 {
		t.Fatal("worker read source after binding change")
	}
	source.archive = repositoryFixture(t, `module "shared" { source = "../network-other" }`)
	id = deliver(t, service, eventFixture("refs/tags/network/v1.2.4", testSHA2, testBinding.InstallationID), testDelivery2, true, 202)[0]
	runJob(t, service, id, "failed", "github_module_depends_on_parent")
	if _, err := config.Catalog.AtVersion(ctx, testBinding.address(), "1.2.4"); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatal("invalid module was staged")
	}
}

func TestTemporarySourceFailureRetriesAndCoordinateConflictSurvives(t *testing.T) {
	ctx := context.Background()
	config, source, _ := newFixture(t)
	service := newService(t, config)
	now := time.Now().UTC()
	service.now = func() time.Time { return now }
	first := eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID)
	id := deliver(t, service, first, testDelivery, true, 202)[0]
	source.err = ErrSourceUnavailable
	runJob(t, service, id, "queued", "github_temporarily_unavailable")
	advanced, err := service.runOne(ctx)
	if err != nil || advanced {
		t.Fatal("worker skipped retry delay")
	}
	now = now.Add(time.Minute)
	source.err = nil
	original := runJob(t, service, id, "staged", "")
	source.commit = testSHA2
	first.After = testSHA2
	id2 := deliver(t, service, first, testDelivery2, true, 202)[0]
	runJob(t, service, id2, "failed", "release_conflict")
	release, err := config.Catalog.Get(ctx, original.ReleaseID)
	if err != nil || release.Manifest.Commit != testSHA {
		t.Fatalf("conflicting tag altered first release: %v", err)
	}
}

func TestSealedCatalogStopsSourceReadAndRecordsFailure(t *testing.T) {
	ctx := context.Background()
	config, source, _ := newFixture(t)
	service := newService(t, config)
	id := deliver(t, service, eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID), testDelivery, true, 202)[0]
	// This local test fixture isolates the transition signal. Import correctness
	// is exercised by the catalog recovery tests.
	validTime := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := config.Queue.db.ExecContext(ctx,
		"UPDATE recovery_control SET sealed=TRUE,cutoff=$1,expiry=$1 WHERE id=1", validTime); err != nil {
		t.Fatal(err)
	}
	runJob(t, service, id, "failed", "catalog_recovery_sealed")
	if source.calls != 0 {
		t.Fatal("sealed catalog attempted a GitHub read")
	}
}

func TestReceiptPruningKeepsQueuedJobsAndCatalogReleases(t *testing.T) {
	ctx := context.Background()
	config, _, _ := newFixture(t)
	service := newService(t, config)
	now := time.Now().UTC()
	service.now = func() time.Time { return now }
	first := deliver(t, service, eventFixture("refs/tags/network/v1.2.3", testSHA, testBinding.InstallationID), testDelivery, true, 202)[0]
	staged := runJob(t, service, first, "staged", "")
	second := deliver(t, service, eventFixture("refs/tags/network/v1.2.4", testSHA, testBinding.InstallationID), testDelivery2, true, 202)[0]
	if err := config.Queue.prune(ctx, now.Add(jobRetention+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Status(ctx, first); !errors.Is(err, ErrJobAbsent) {
		t.Fatalf("old terminal receipt was not pruned: %v", err)
	}
	if job, err := service.Status(ctx, second); err != nil || job.State != "queued" {
		t.Fatalf("pending job was pruned: %v", err)
	}
	if _, err := config.Catalog.Get(ctx, staged.ReleaseID); err != nil {
		t.Fatalf("receipt pruning altered a candidate release: %v", err)
	}
}
