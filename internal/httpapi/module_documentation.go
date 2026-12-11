package httpapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/ingest"
)

func (s *server) moduleDocumentation(w http.ResponseWriter, r *http.Request) {
	release, ok := s.authorizedRelease(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	m := release.Manifest
	if m.Kind != catalog.Module || m.Archive == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	select {
	case s.schemaWorkers <- struct{}{}:
		defer func() { <-s.schemaWorkers }()
	default:
		writeProblem(w, http.StatusTooManyRequests, "documentation_busy", "The registry is processing other large artifact documents. Try again.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	reader, err := s.config.Blobs.Open(ctx, m.Archive.SHA256)
	if errors.Is(err, blob.ErrNotFound) {
		writeProblem(w, http.StatusServiceUnavailable, "artifact_unavailable", "The exact release archive is unavailable.")
		return
	}
	if err != nil {
		s.failure(w, err)
		return
	}
	defer reader.Close()
	path, ok := blob.SnapshotPath(reader)
	if !ok {
		s.failure(w, errors.New("storage failed to provide a verified file snapshot"))
		return
	}
	documentation, err := ingest.ReadModuleDocumentation(ctx, ingest.Input{Path: path, Size: m.Archive.Size},
		m.Archive.Filename, m.ModuleSubdir)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"release_id": release.ID, "archive_sha256": m.Archive.SHA256, "documentation": documentation,
	})
}
