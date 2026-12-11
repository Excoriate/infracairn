package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func requiresRecoveryCheck(path string) bool {
	if strings.HasPrefix(path, "/v1/") || strings.HasPrefix(path, "/mirror/") ||
		strings.HasPrefix(path, "/downloads/") {
		return true
	}
	switch path {
	case "/api/v1/whoami", "/api/v1/session", "/api/v1/status", "/api/v1/recovery":
		return false
	}
	return strings.HasPrefix(path, "/api/v1/") && !strings.HasPrefix(path, "/api/v1/auth/")
}

func (s *server) checkRecovery(ctx context.Context) error {
	if err := s.config.DB.CheckMigrationStore(ctx); err != nil {
		return err
	}
	_, err := s.config.DB.CheckRecovery(ctx, s.base.Host, s.config.RecoveryTrust)
	return err
}

func (s *server) recoveryStatus(w http.ResponseWriter, r *http.Request) {
	if !principal(r).Can(access.Admin, "") {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	state, err := s.config.DB.CheckRecovery(ctx, s.base.Host, s.config.RecoveryTrust)
	label := "ordinary"
	switch {
	case errors.Is(err, catalog.ErrRecoveryLease):
		label = "lease_invalid"
	case errors.Is(err, catalog.ErrRecoveryTrust):
		label = "trust_required"
	case err != nil:
		s.failure(w, err)
		return
	case state.Sealed:
		label = "valid"
	}
	view := map[string]any{"state": label, "mode": "ordinary"}
	if state.Sealed {
		view["mode"], view["scope"], view["origin"] = "sealed", state.Scope, state.Origin
		view["cutoff"], view["expires_at"], view["epoch"] = state.Cutoff, state.ExpiresAt, state.Epoch
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *server) recoveryAllowed(w http.ResponseWriter, r *http.Request) bool {
	if err := s.checkRecovery(r.Context()); err != nil {
		// Native clients can follow this header without a JSON response body.
		w.Header().Del("X-Terraform-Get")
		s.failure(w, err)
		return false
	}
	return true
}

// Metadata is buffered by the handler until WriteHeader. Recheck the lease
// there so projection changes or expiry during a query cannot expose results.
type policyResponse struct {
	http.ResponseWriter
	check   func() bool
	started bool
	denied  bool
}

func (w *policyResponse) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	if status >= 200 && status < 300 && !w.check() {
		w.denied = true
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *policyResponse) Write(data []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if w.denied {
		return len(data), nil
	}
	return w.ResponseWriter.Write(data)
}
