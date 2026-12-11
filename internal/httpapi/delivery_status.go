package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
)

func (s *server) deliveryStatus(w http.ResponseWriter, r *http.Request) {
	release, err := s.config.DB.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failure(w, err)
		return
	}
	if !administrable(release, principal(r)) || release.Access == catalog.Revoked {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	var selected []catalog.Artifact
	os, arch := r.URL.Query().Get("os"), r.URL.Query().Get("arch")
	if release.Manifest.Kind == catalog.Module && release.Manifest.Archive != nil && os == "" && arch == "" {
		selected = []catalog.Artifact{*release.Manifest.Archive}
	} else if target, ok := release.Manifest.Platform(os, arch); ok {
		if release.Manifest.Checksums == nil || release.Manifest.Signature == nil {
			s.failure(w, errors.New("provider manifest is missing integrity metadata"))
			return
		}
		selected = []catalog.Artifact{target, *release.Manifest.Checksums, *release.Manifest.Signature}
	} else {
		writeProblem(w, http.StatusBadRequest, "invalid_delivery_target", "Choose the exact platform for a provider release.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	for _, artifact := range selected {
		reader, err := s.config.Blobs.Open(ctx, artifact.SHA256)
		if err != nil {
			writeProblem(w, http.StatusServiceUnavailable, "release_artifact_unavailable", "One or more exact stored artifacts did not pass readback.")
			return
		}
		sized, ok := reader.(io.Seeker)
		if !ok {
			_ = reader.Close()
			s.failure(w, errors.New("artifact readback could not verify its length"))
			return
		}
		size, err := sized.Seek(0, io.SeekEnd)
		if closeErr := reader.Close(); err != nil || closeErr != nil || size != artifact.Size {
			writeProblem(w, http.StatusServiceUnavailable, "release_artifact_unavailable", "Stored artifact length did not match the admitted manifest.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"release_id": release.ID, "state": release.Access, "verified_at": s.now().UTC(), "artifacts": selected,
	})
}
