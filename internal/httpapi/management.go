package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
	"github.com/Excoriate/infracairn/internal/ingest"
	version "github.com/hashicorp/go-version"
)

func sortReleases(releases []catalog.Release) {
	slices.SortFunc(releases, func(a, b catalog.Release) int {
		av, errA := version.NewSemver(a.Manifest.Version)
		bv, errB := version.NewSemver(b.Manifest.Version)
		if errA != nil || errB != nil {
			return strings.Compare(b.Manifest.Version, a.Manifest.Version)
		}
		return bv.Compare(av)
	})
}

type packageSummary struct {
	Address catalog.Address `json:"address"`
	Latest  releaseSummary  `json:"latest"`
	Public  bool            `json:"public"`
}

type releaseSummary struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Title   string `json:"title,omitempty"`
	Summary string `json:"summary,omitempty"`
}

func (s *server) catalog(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(query) > 160 {
		writeProblem(w, http.StatusBadRequest, "invalid_search", "Use a search term of at most 160 bytes.")
		return
	}
	p := principal(r)
	matches, err := s.config.DB.Browse(r.Context(), p.BrowseNamespaces(), p.Can(access.Admin, ""), query, 100)
	if err != nil {
		s.failure(w, err)
		return
	}
	packages := make([]packageSummary, 0, len(matches))
	for _, m := range matches {
		packages = append(packages, packageSummary{m.Address, releaseSummary{m.ID, m.Version, m.Title, m.Summary}, m.Public})
	}
	writeJSON(w, http.StatusOK, map[string]any{"packages": packages})
}

func (s *server) listReleases(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a := catalog.Address{Kind: catalog.Kind(q.Get("kind")), Namespace: q.Get("namespace"),
		Name: q.Get("name"), System: q.Get("system"), Origin: q.Get("origin")}
	p := principal(r)
	if q.Get("include") == "history" && (p.Can(access.Publisher, a.Namespace) || p.Can(access.Approver, a.Namespace)) {
		if err := a.Validate(); err != nil {
			s.failure(w, catalog.ErrNotFound)
			return
		}
		releases, err := s.config.DB.History(r.Context(), a)
		if err != nil {
			s.failure(w, err)
			return
		}
		sortReleases(releases)
		writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
		return
	}
	releases, ok := s.visibleVersions(w, r, a, true)
	if ok {
		writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
	}
}

func (s *server) authorizedRelease(w http.ResponseWriter, r *http.Request, id string) (catalog.Release, bool) {
	release, err := s.config.DB.Get(r.Context(), id)
	if err != nil {
		s.failure(w, err)
		return catalog.Release{}, false
	}
	p := principal(r)
	if !visible(release, p) && !administrable(release, p) {
		s.failure(w, catalog.ErrNotFound)
		return catalog.Release{}, false
	}
	return release, true
}

func (s *server) release(w http.ResponseWriter, r *http.Request) {
	release, ok := s.authorizedRelease(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	p := principal(r)
	evidence := []catalog.Evidence{}
	if p.Can(access.Reader, release.Manifest.Namespace) || p.CanPreview(release.Manifest.Namespace, release.ID) {
		observed, err := s.config.DB.Evidence(r.Context(), release.ID)
		if err != nil {
			s.failure(w, err)
			return
		}
		for _, record := range observed {
			if administrable(release, p) || record.Actor == p.Actor {
				evidence = append(evidence, record)
			}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		catalog.Release
		Evidence []catalog.Evidence `json:"evidence"`
	}{release, evidence})
}

func (s *server) compare(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, ok := s.authorizedRelease(w, r, q.Get("before"))
	if !ok {
		return
	}
	after, ok := s.authorizedRelease(w, r, q.Get("after"))
	if !ok {
		return
	}
	if before.Manifest.Address != after.Manifest.Address || before.Manifest.Kind != catalog.Module {
		writeProblem(w, http.StatusUnprocessableEntity, "incompatible_comparison", "Choose two releases of the same module.")
		return
	}
	var old, current contracts.Contract
	if len(before.Manifest.Contract) == 0 || len(after.Manifest.Contract) == 0 {
		writeProblem(w, http.StatusUnprocessableEntity, "contract_unavailable", "One or both releases have no module contract.")
		return
	}
	if err := json.Unmarshal(before.Manifest.Contract, &old); err != nil {
		s.failure(w, err)
		return
	}
	if err := json.Unmarshal(after.Manifest.Contract, &current); err != nil {
		s.failure(w, err)
		return
	}
	changes := contracts.Diff(old, current)
	if changes == nil {
		changes = []contracts.Change{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes})
}

func (s *server) getNamespace(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	if !principal(r).Can(access.NamespaceAdmin, ns) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	policy, err := s.config.DB.GetNamespace(r.Context(), ns)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policy)
}

func (s *server) configureNamespace(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.Can(access.NamespaceAdmin, r.PathValue("ns")) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	var n catalog.Namespace
	if err := decodeJSON(w, r, &n, 64<<10); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_namespace", "Provide a valid JSON namespace definition.")
		return
	}
	if n.Name == "" {
		n.Name = r.PathValue("ns")
	}
	if err := n.Validate(); err != nil || n.Name != r.PathValue("ns") {
		writeProblem(w, http.StatusBadRequest, "invalid_namespace", "Namespace identity and requirements are invalid.")
		return
	}
	var err error
	if p.Can(access.Admin, "") {
		err = s.config.DB.ConfigureNamespace(r.Context(), n, p.Actor)
	} else {
		err = s.config.DB.ConfigureExistingNamespacePolicy(r.Context(), n, p.Actor)
		if errors.Is(err, catalog.ErrState) {
			writeProblem(w, http.StatusForbidden, "visibility_change_denied", "Only an instance administrator can change namespace visibility.")
			return
		}
	}
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (s *server) audit(w http.ResponseWriter, r *http.Request) {
	ns := r.PathValue("ns")
	p := principal(r)
	if !p.Can(access.Approver, ns) && !p.Can(access.NamespaceAdmin, ns) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	if _, err := s.config.DB.GetNamespace(r.Context(), ns); err != nil {
		s.failure(w, err)
		return
	}
	result, err := s.config.DB.Audit(r.Context(), ns, 100)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": result})
}

func (s *server) systemAudit(w http.ResponseWriter, r *http.Request) {
	if !principal(r).Can(access.Admin, "") {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	events, err := s.config.DB.Audit(r.Context(), "", 100)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *server) stage(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.Actor == "" || !slices.Contains(p.Roles, access.Admin) && !slices.Contains(p.Roles, access.Publisher) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.config.UploadLimit+(2<<20))
	reader, err := r.MultipartReader()
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_upload", "Provide a multipart request with a manifest and artifact files.")
		return
	}
	dir, err := os.MkdirTemp(s.config.UploadDir, "stage-")
	if err != nil {
		s.failure(w, err)
		return
	}
	defer os.RemoveAll(dir)
	var manifest catalog.Manifest
	files := map[string]ingest.Input{}
	hasManifest := false
	var size int64
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			uploadError(w, err)
			return
		}
		name, file := part.FormName(), part.FileName()
		switch {
		case name == "manifest" && !hasManifest && file == "":
			err = decode(io.LimitReader(part, 1<<20), &manifest)
			if err == nil && !p.Can(access.Publisher, manifest.Namespace) {
				part.Close()
				s.failure(w, catalog.ErrNotFound)
				return
			}
			hasManifest = err == nil
		case name == "artifact" && file != "" && files[file].Path == "" && len(files) < 70:
			f, openErr := os.CreateTemp(dir, "upload-")
			if openErr != nil {
				part.Close()
				s.failure(w, openErr)
				return
			}
			n, copyErr := io.Copy(f, io.LimitReader(part, s.config.UploadLimit-size+1))
			size += n
			err = errors.Join(copyErr, f.Close())
			if size > s.config.UploadLimit {
				err = &http.MaxBytesError{Limit: s.config.UploadLimit}
			}
			files[file] = ingest.Input{Path: f.Name(), Size: n}
		default:
			err = errors.New("invalid or duplicate multipart part")
		}
		part.Close()
		if err != nil {
			uploadError(w, err)
			return
		}
	}
	if !hasManifest || len(files) == 0 || manifest.Address.Validate() != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_upload", "Supply the coordinate and at least one referenced artifact.")
		return
	}
	if _, err := s.config.DB.GetNamespace(r.Context(), manifest.Namespace); err != nil {
		s.failure(w, err)
		return
	}
	manifest, err = ingest.PrepareTrusted(r.Context(), manifest, files, s.config.Blobs, s.config.TrustedKeys[manifest.Namespace])
	if err != nil {
		s.config.Logger.Warn("release artifact verification failed", "namespace", manifest.Namespace)
		writeProblem(w, http.StatusUnprocessableEntity, "artifact_verification_failed",
			"Check the archive layout, declared sizes and digests, and the namespace's signing-key policy.")
		return
	}
	release, created, err := s.config.DB.Stage(r.Context(), manifest, p.Actor)
	if err != nil {
		s.failure(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, release)
}

func uploadError(w http.ResponseWriter, err error) {
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		writeProblem(w, http.StatusRequestEntityTooLarge, "upload_too_large", "The upload exceeds the configured request limit.")
		return
	}
	writeProblem(w, http.StatusBadRequest, "invalid_upload", "Upload each referenced file once with a single JSON manifest.")
}

type transition func(context.Context, string, string, string) (catalog.Release, error)

func (s *server) promote(w http.ResponseWriter, r *http.Request) {
	s.transition(w, r, s.config.DB.Promote)
}
func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	s.transition(w, r, s.config.DB.Revoke)
}
func (s *server) deprecate(w http.ResponseWriter, r *http.Request) {
	s.transition(w, r, s.config.DB.Deprecate)
}

func (s *server) transition(w http.ResponseWriter, r *http.Request, move transition) {
	id := r.PathValue("id")
	p := principal(r)
	release, err := s.config.DB.Get(r.Context(), id)
	if err != nil {
		s.failure(w, err)
		return
	}
	if !p.Can(access.Approver, release.Manifest.Namespace) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &body, 8192); err != nil || len(body.Reason) > 2000 ||
		(strings.HasSuffix(r.URL.Path, "/revoke") && strings.TrimSpace(body.Reason) == "") {
		writeProblem(w, http.StatusBadRequest, "invalid_reason", "Supply a valid decision reason of at most 2000 bytes.")
		return
	}
	result, err := move(r.Context(), id, p.Actor, body.Reason)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *server) recordEvidence(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id := r.PathValue("id")
	var e catalog.Evidence
	if err := decodeJSON(w, r, &e, 16<<10); err != nil || e.Actor != "" || e.Workflow != "" {
		writeProblem(w, http.StatusBadRequest, "invalid_evidence", "Provide allowlisted test evidence. The credential supplies the actor.")
		return
	}
	release, err := s.config.DB.Get(r.Context(), id)
	if err != nil {
		s.failure(w, err)
		return
	}
	if !p.CanRecord(release.Manifest.Namespace, id, e.Profile) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	e.Actor, e.Workflow = p.Actor, p.ID
	if err := e.Validate(s.now()); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_evidence", "Check the profile, digests, engine, result and validity interval.")
		return
	}
	created, err := s.config.DB.AddEvidence(r.Context(), id, e)
	if err != nil {
		s.failure(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]bool{"recorded": created})
}
