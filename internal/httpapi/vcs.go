package httpapi

import (
	"errors"
	"net/http"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/vcs"
)

func (s *server) githubWebhook(w http.ResponseWriter, r *http.Request) {
	if s.config.VCS == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	s.config.VCS.Webhook(w, r)
}

func (s *server) vcsJobs(w http.ResponseWriter, r *http.Request) {
	if s.config.VCS == nil || !principal(r).Can(access.Admin, "") {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	jobs, err := s.config.VCS.Jobs(r.Context(), 50)
	if err != nil {
		s.failure(w, err)
		return
	}
	if jobs == nil {
		jobs = []vcs.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *server) vcsJob(w http.ResponseWriter, r *http.Request) {
	if s.config.VCS == nil || !principal(r).Can(access.Admin, "") {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	job, err := s.config.VCS.Status(r.Context(), r.PathValue("id"))
	if errors.Is(err, vcs.ErrJobAbsent) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}
