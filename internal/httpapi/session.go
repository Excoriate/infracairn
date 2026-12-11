package httpapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
)

func (s *server) whoami(w http.ResponseWriter, r *http.Request) {
	identity := principal(r)
	admin := identity.Can(access.Admin, "")
	canMirror := admin || slices.Contains(identity.Roles, access.Publisher)
	roles := identity.Roles
	if roles == nil {
		roles = []access.Role{}
	}
	writeJSON(w, http.StatusOK, struct {
		Actor      string        `json:"actor"`
		Credential string        `json:"credential_id,omitempty"`
		Roles      []access.Role `json:"roles"`
		Namespaces []string      `json:"namespaces,omitempty"`
		OIDC       bool          `json:"oidc,omitempty"`
		VCS        bool          `json:"vcs,omitempty"`
		Recovery   bool          `json:"recovery,omitempty"`
		MirrorSync bool          `json:"mirror_sync,omitempty"`
	}{identity.Actor, identity.ID, roles, identity.Namespaces, s.config.BrowserOIDC,
		admin && s.config.VCS != nil, admin, canMirror && s.config.MirrorSync != nil})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != s.base.String() {
		writeProblem(w, http.StatusForbidden, "invalid_origin", "Open the registry at its configured browser origin to sign in.")
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &body, 4096); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_request", "Provide a token in a JSON object.")
		return
	}
	p, ok := s.config.Auth.Resolve(body.Token)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "invalid_credential", "Registry credential is invalid or expired.")
		return
	}
	expiry := s.now().Add(8 * time.Hour)
	if !p.ExpiresAt.IsZero() && p.ExpiresAt.Before(expiry) {
		expiry = p.ExpiresAt
	}
	value, err := s.config.Seal.Encode(s.sessionPurpose(), session{Identity: p.ID, Expires: expiry.Unix()})
	if err != nil {
		s.failure(w, err)
		return
	}
	s.setSession(w, value, expiry, 0)
	s.whoami(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
}

func (s *server) logout(w http.ResponseWriter, _ *http.Request) {
	s.setSession(w, "", time.Unix(1, 0), -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) sessionPurpose() string {
	return "session:" + s.base.Host
}

func (s *server) setSession(w http.ResponseWriter, value string, expiry time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", Expires: expiry, MaxAge: maxAge,
		HttpOnly: true, Secure: s.base.Scheme == "https", SameSite: http.SameSiteStrictMode})
}

func (s *server) readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.config.DB.Ready(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unready", "database": "unavailable"})
		return
	}
	if err := s.checkRecovery(ctx); err != nil {
		s.failure(w, err)
		return
	}
	if err := s.probeStorage(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unready", "database": "ready", "storage": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "database": "ready", "storage": "ready"})
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	if !principal(r).Can(access.Admin, "") {
		writeProblem(w, http.StatusNotFound, "not_found", "Resource not found.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	state, code := "ready", http.StatusOK
	if err := s.config.DB.Ready(ctx); err != nil {
		state, code = "unavailable", http.StatusServiceUnavailable
	} else if err := s.checkRecovery(ctx); err != nil {
		s.failure(w, err)
		return
	}
	storageStatus := "ready"
	if err := s.probeStorage(ctx); err != nil {
		storageStatus, code = "unavailable", http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]string{"database": state, "storage": s.config.Storage, "storage_status": storageStatus})
}

func (s *server) probeStorage(ctx context.Context) error {
	if s.config.ProbeDigest == "" {
		return nil
	}
	reader, err := s.config.Blobs.Open(ctx, s.config.ProbeDigest)
	if err != nil {
		return err
	}
	return reader.Close()
}
