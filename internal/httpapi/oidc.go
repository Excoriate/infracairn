package httpapi

import (
	"net/http"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/identity"
)

const challengeCookie = "infracairn_oidc_challenge"

func (s *server) resolveIdentity(id string, expires time.Time) (access.Principal, bool) {
	if !expires.After(s.now()) {
		return access.Principal{}, false
	}
	if strings.HasPrefix(id, "oidc:") {
		if s.config.Identity == nil {
			return access.Principal{}, false
		}
		return s.config.Identity.Resolve(id, expires)
	}
	return s.config.Auth.ResolveID(id)
}

func (s *server) workloadExchange(w http.ResponseWriter, r *http.Request) {
	if s.config.Identity == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	var body struct {
		SubjectToken string `json:"subject_token"`
	}
	if err := decodeJSON(w, r, &body, 26<<10); err != nil || body.SubjectToken == "" {
		writeProblem(w, http.StatusBadRequest, "invalid_workload_exchange", "Provide a configured issuer's token in subject_token.")
		return
	}
	actor, err := s.config.Identity.Workload(r.Context(), body.SubjectToken)
	if err != nil {
		writeProblem(w, http.StatusUnauthorized, "workload_identity_refused", "The token does not match an authorized workload binding.")
		return
	}
	credential, err := s.config.Seal.Encode("workload:"+s.base.Host, session{Identity: actor.ID, Expires: actor.ExpiresAt.Unix()})
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": credential, "token_type": "Bearer", "expires_at": actor.ExpiresAt})
}

func (s *server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if !s.config.BrowserOIDC || s.config.Identity == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	location, challenge, err := s.config.Identity.BrowserStart()
	if err != nil {
		s.failure(w, err)
		return
	}
	sealed, err := s.config.Seal.Encode("browser-challenge:"+s.base.Host, challenge)
	if err != nil {
		s.failure(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: challengeCookie, Value: sealed, Path: "/auth/oidc/callback",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 300})
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func (s *server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if !s.config.BrowserOIDC || s.config.Identity == nil {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	cookie, cookieErr := r.Cookie(challengeCookie)
	http.SetCookie(w, &http.Cookie{Name: challengeCookie, Path: "/auth/oidc/callback", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	var challenge identity.Challenge
	if cookieErr != nil || !s.config.Seal.Decode("browser-challenge:"+s.base.Host, cookie.Value, &challenge) {
		writeProblem(w, http.StatusUnauthorized, "oidc_session_refused", "Restart sign-in from the registry.")
		return
	}
	actor, err := s.config.Identity.BrowserFinish(r.Context(), r.URL.Query().Get("code"), r.URL.Query().Get("state"), challenge)
	if err != nil {
		writeProblem(w, http.StatusUnauthorized, "oidc_session_refused", "The identity provider could not complete this sign-in. Restart from the registry.")
		return
	}
	sealed, err := s.config.Seal.Encode(s.sessionPurpose(), session{Identity: actor.ID, Expires: actor.ExpiresAt.Unix()})
	if err != nil {
		s.failure(w, err)
		return
	}
	s.setSession(w, sealed, actor.ExpiresAt, 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
