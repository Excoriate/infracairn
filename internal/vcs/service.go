package vcs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/ingest"
)

const maxWebhook = 8 << 20
const stagingRetention = 24 * time.Hour

var stagingName = regexp.MustCompile(`^github-stage-[0-9]+$`)

type Config struct {
	Queue         *Queue
	Bindings      []Binding
	WebhookSecret []byte
	Source        Source
	Catalog       *catalog.DB
	Blobs         blob.Store
	UploadDir     string
}

type Service struct {
	config   Config
	bindings map[string]Binding
	slots    chan struct{}
	wake     chan struct{}
	now      func() time.Time
}

// New assembles push intake and reconciliation for an explicitly configured app.
func New(c Config) (*Service, error) {
	if c.Queue == nil || c.Source == nil || c.Catalog == nil || c.Blobs == nil ||
		c.UploadDir == "" || len(c.WebhookSecret) < 32 || len(c.WebhookSecret) > 1024 {
		return nil, errors.New("GitHub App queue, source, catalog, blobs, upload directory and a webhook secret of 32 to 1024 bytes are required")
	}
	if err := validateBindings(c.Bindings); err != nil {
		return nil, err
	}
	bindings := make(map[string]Binding, len(c.Bindings))
	for _, binding := range c.Bindings {
		bindings[binding.key()] = binding
	}
	c.UploadDir = filepath.Join(c.UploadDir, "github-app")
	if err := os.Mkdir(c.UploadDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(c.UploadDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("GitHub App staging must be a private directory")
	}
	c.WebhookSecret = append([]byte(nil), c.WebhookSecret...)
	c.Bindings = nil
	return &Service{config: c, bindings: bindings, slots: make(chan struct{}, 4), wake: make(chan struct{}, 1), now: time.Now}, nil
}

func (s *Service) pruneStaging(now time.Time) error {
	entries, err := os.ReadDir(s.config.UploadDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !stagingName.MatchString(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.ModTime().Before(now.Add(-stagingRetention)) {
			if err := os.RemoveAll(filepath.Join(s.config.UploadDir, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

type pushEvent struct {
	Ref        string `json:"ref"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Created    bool   `json:"created"`
	Deleted    bool   `json:"deleted"`
	Forced     bool   `json:"forced"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
	Installation struct {
		ID int64 `json:"id"`
	} `json:"installation"`
}

func trustedDelivery(value string, secret, body []byte) bool {
	encoded, ok := strings.CutPrefix(value, "sha256=")
	if !ok || len(encoded) != 64 {
		return false
	}
	signature, err := hex.DecodeString(encoded)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(signature, mac.Sum(nil))
}

// Webhook accepts signed creation deliveries and acknowledges only after durable enqueue.
func (s *Service) Webhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if len(r.Header.Values("X-Hub-Signature-256")) != 1 || len(r.Header.Values("X-GitHub-Event")) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhook)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !trustedDelivery(r.Header.Get("X-Hub-Signature-256"), s.config.WebhookSecret, body) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Header.Get("X-GitHub-Event") != "push" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	guid := strings.ToLower(r.Header.Get("X-GitHub-Delivery"))
	var event pushEvent
	if len(r.Header.Values("X-GitHub-Delivery")) != 1 || !deliveryID.MatchString(guid) || json.Unmarshal(body, &event) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	tag, tagged := strings.CutPrefix(event.Ref, "refs/tags/")
	if !tagged || !event.Created || event.Deleted || event.Forced {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(tag) > 200 || !cleanPath(tag) || !tagSHA.MatchString(event.After) ||
		event.After == emptySHA || event.Before != emptySHA {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	jobs := s.deliveryJobs(guid, tag, event)
	if len(jobs) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if state, err := s.config.Catalog.Recovery(ctx); err != nil || state.Sealed {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if err := s.config.Queue.enqueue(ctx, jobs); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	ids := make([]string, 0, len(jobs))
	for _, job := range jobs {
		ids = append(ids, job.ID)
	}
	// Response delivery cannot roll back jobs already committed to the queue.
	_ = json.NewEncoder(w).Encode(map[string][]string{"jobs": ids})
}

func (s *Service) deliveryJobs(guid, tag string, event pushEvent) []Job {
	var jobs []Job
	for key, binding := range s.bindings {
		if binding.InstallationID != event.Installation.ID || binding.RepositoryID != event.Repository.ID ||
			!strings.EqualFold(binding.Repository, event.Repository.FullName) {
			continue
		}
		if version, ok := binding.version(tag); ok {
			jobs = append(jobs, Job{
				ID:       catalog.Digest([]byte(key + "/" + tag + "/" + event.After)),
				Delivery: guid, BindingKey: key, Namespace: binding.Namespace, Tag: tag,
				Version: version, ObservedSHA: event.After, EnqueuedAt: s.now().UnixMilli(),
			})
		}
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].ID < jobs[j].ID })
	return jobs
}

func (s *Service) Status(ctx context.Context, id string) (Job, error) {
	return s.config.Queue.Status(ctx, id)
}

func (s *Service) Jobs(ctx context.Context, limit int) ([]Job, error) {
	return s.config.Queue.Jobs(ctx, limit)
}

// Run reconciles durable jobs until its server shuts down.
func (s *Service) Run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var nextPrune time.Time
	for ctx.Err() == nil {
		if now := s.now(); !now.Before(nextPrune) {
			if err := s.config.Queue.prune(ctx, now); err != nil && ctx.Err() == nil {
				return err
			}
			if err := s.pruneStaging(now); err != nil && ctx.Err() == nil {
				return err
			}
			nextPrune = now.Add(time.Hour)
		}
		processed, err := s.runOne(ctx)
		if err != nil && !errors.Is(err, errLostLease) {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if processed {
			continue
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		case <-s.wake:
		}
	}
	return nil
}

func (s *Service) runOne(ctx context.Context) (bool, error) {
	job, err := s.config.Queue.claim(ctx, s.now())
	if err != nil || job.ID == "" {
		return false, err
	}
	jobContext, cancel := context.WithTimeout(ctx, 90*time.Second)
	err = s.reconcile(jobContext, job)
	if jobContext.Err() != nil && err != nil {
		err = jobContext.Err()
	}
	cancel()
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	state, code := jobOutcome(err)
	next := s.now()
	if state == "queued" {
		if job.Attempt >= maxAttempts {
			state = "failed"
		} else {
			next = next.Add(time.Duration(1<<job.Attempt) * 5 * time.Second)
		}
	}
	return true, s.config.Queue.finish(ctx, job, state, code, next)
}

var (
	errBindingChanged = errors.New("github_binding_changed")
	errLeaseExpired   = errors.New("lease_expired")
)

func jobOutcome(err error) (string, string) {
	for _, permanent := range []error{
		errBindingChanged, errLeaseExpired, ErrSourceAuthorization, ErrRepositoryChanged, ErrTagChanged,
		ErrSourceInvalid, errModuleMissing, errModuleEscape, errArchiveInvalid,
	} {
		if errors.Is(err, permanent) {
			return "failed", permanent.Error()
		}
	}
	switch {
	case err == nil:
		return "staged", ""
	case errors.Is(err, ingest.ErrInvalid):
		return "failed", "module_verification_failed"
	case errors.Is(err, catalog.ErrConflict):
		return "failed", "release_conflict"
	case errors.Is(err, catalog.ErrRecoverySealed):
		return "failed", "catalog_recovery_sealed"
	case errors.Is(err, catalog.ErrNotFound):
		return "failed", "namespace_unavailable"
	case errors.Is(err, ErrSourceUnavailable):
		return "queued", ErrSourceUnavailable.Error()
	default:
		return "queued", "staging_temporarily_unavailable"
	}
}

func (s *Service) reconcile(ctx context.Context, job Job) error {
	binding, ok := s.bindings[job.BindingKey]
	if !ok {
		return errBindingChanged
	}
	if job.ManifestHash != "" {
		current, err := s.config.Catalog.Get(ctx, job.ReleaseID)
		switch {
		case err == nil:
			if current.Digest != job.ManifestHash {
				return catalog.ErrConflict
			}
			return nil
		case !errors.Is(err, catalog.ErrNotFound):
			return err
		}
	}
	if job.Attempt > maxAttempts {
		return errLeaseExpired
	}
	recovery, err := s.config.Catalog.Recovery(ctx)
	if err != nil {
		return err
	}
	if recovery.Sealed {
		return catalog.ErrRecoverySealed
	}
	if _, err := s.config.Catalog.GetNamespace(ctx, binding.Namespace); err != nil {
		return err
	}
	commit, body, err := s.config.Source.Archive(ctx, binding, job.Tag, job.ObservedSHA)
	if err != nil {
		return err
	}
	if body == nil {
		return ErrSourceInvalid
	}
	defer body.Close()
	if !tagSHA.MatchString(commit) || commit == emptySHA {
		return ErrSourceInvalid
	}
	dir, err := os.MkdirTemp(s.config.UploadDir, "github-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	repoArchive, err := downloadZIP(ctx, dir, body)
	if err != nil {
		return err
	}
	artifact, input, err := packModule(ctx, dir, repoArchive, binding.ModulePath)
	if err != nil {
		return err
	}
	repository := "https://github.com/" + binding.Repository + "/tree/" + commit
	if binding.ModulePath != "." {
		repository += "/" + binding.ModulePath
	}
	manifest, err := ingest.Prepare(ctx, catalog.Manifest{
		Address: binding.address(), Version: job.Version, Commit: commit,
		Repository: repository, Archive: &artifact,
	}, map[string]ingest.Input{moduleArchive: input}, s.config.Blobs)
	if err != nil {
		return err
	}
	bytes, err := json.Marshal(manifest.Normalize())
	if err != nil {
		return err
	}
	if err := s.config.Queue.checkpoint(ctx, job, commit, manifest.ID(), catalog.Digest(bytes)); err != nil {
		return err
	}
	actor := fmt.Sprintf("github-app:%d:%d", binding.InstallationID, binding.RepositoryID)
	_, _, err = s.config.Catalog.Stage(ctx, manifest, actor)
	return err
}
