package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/mirrorsync"
)

type mirrorIntentStatus struct {
	mirrorsync.IntentView
	Release *mirrorReleaseStatus `json:"release,omitempty"`
}

type mirrorReleaseStatus struct {
	ID     string        `json:"id"`
	Digest string        `json:"manifest_sha256"`
	State  catalog.State `json:"state"`
}

func (s *server) mirrorStatus(ctx context.Context, intent mirrorsync.IntentView) (mirrorIntentStatus, error) {
	result := mirrorIntentStatus{IntentView: intent}
	id := (catalog.Manifest{Address: intent.Address, Version: intent.Version}).ID()
	release, err := s.config.DB.Get(ctx, id)
	if errors.Is(err, catalog.ErrNotFound) {
		return result, nil
	}
	if err != nil {
		return mirrorIntentStatus{}, err
	}
	result.Release = &mirrorReleaseStatus{ID: release.ID, Digest: release.Digest, State: release.Access}
	return result, nil
}

func canReadMirrorIntent(p access.Principal, address catalog.Address) bool {
	return p.Can(access.Publisher, address.Namespace) || p.Can(access.Approver, address.Namespace)
}

func (s *server) mirrorIntents(w http.ResponseWriter, r *http.Request) {
	results := []mirrorIntentStatus{}
	if s.config.MirrorSync != nil {
		p := principal(r)
		for _, intent := range s.config.MirrorSync.Intents() {
			if !canReadMirrorIntent(p, intent.Address) {
				continue
			}
			status, err := s.mirrorStatus(r.Context(), intent)
			if err != nil {
				s.failure(w, err)
				return
			}
			results = append(results, status)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"intents": results})
}

func (s *server) mirrorIntent(w http.ResponseWriter, r *http.Request) {
	service := s.config.MirrorSync
	if service == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	intent, ok := service.Intent(r.PathValue("id"))
	if !ok || !canReadMirrorIntent(principal(r), intent.Address) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	status, err := s.mirrorStatus(r.Context(), intent)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent": status})
}

func (s *server) syncMirror(w http.ResponseWriter, r *http.Request) {
	service := s.config.MirrorSync
	if service == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	id := r.PathValue("id")
	address, ok := service.Scope(id)
	p := principal(r)
	if !ok || !p.Can(access.Publisher, address.Namespace) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeProblem(w, http.StatusBadRequest, "invalid_mirror_sync", "Supply the configured mirror intent in the path with an empty request.")
		return
	}
	result, err := service.Sync(r.Context(), id, p.Actor)
	switch {
	case errors.Is(err, mirrorsync.ErrSuppressed):
		writeProblem(w, http.StatusConflict, "mirror_sync_suppressed", "This origin release is suppressed by operator policy.")
	case errors.Is(err, mirrorsync.ErrUpstreamNotFound):
		writeProblem(w, http.StatusUnprocessableEntity, "mirror_upstream_missing", "The configured origin lacks this exact release or a required platform.")
	case errors.Is(err, mirrorsync.ErrUnverified):
		writeProblem(w, http.StatusUnprocessableEntity, "mirror_upstream_unverified", "The origin failed the configured HTTPS scope, signature, or artifact checks.")
	case errors.Is(err, mirrorsync.ErrUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		writeProblem(w, http.StatusServiceUnavailable, "mirror_upstream_unavailable", "The registry could not complete the exact sync. Inspect the intent before retrying.")
	case err != nil:
		s.failure(w, err)
	default:
		status := http.StatusOK
		if result.Created {
			status = http.StatusCreated
		}
		writeJSON(w, status, struct {
			IntentID string `json:"intent_id"`
			mirrorsync.Result
		}{IntentID: id, Result: result})
	}
}
