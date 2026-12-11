package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/adoption"
	"github.com/Excoriate/infracairn/internal/attestation"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/identity"
	"github.com/Excoriate/infracairn/internal/mirrorsync"
	"github.com/Excoriate/infracairn/internal/vcs"
)

const cookieName = "infracairn_session"

type Config struct {
	DB               *catalog.DB
	Blobs            blob.Store
	Auth             *access.Directory
	Identity         *identity.Service
	BrowserOIDC      bool
	Seal             *access.Seal
	BaseURL          string
	AllowLocalHTTP   bool
	Web              fs.FS
	Logger           *slog.Logger
	Storage          string
	StorageID        string
	ProbeDigest      string
	UploadDir        string
	UploadLimit      int64
	TrustedKeys      map[string][]string
	RecoveryTrust    *catalog.RecoveryTrust
	VCS              *vcs.Service
	MirrorSync       *mirrorsync.Service
	AttestationKeys  attestation.Trust
	AdoptionPolicies []adoption.Policy
}

type server struct {
	config        Config
	base          *url.URL
	router        *http.ServeMux
	now           func() time.Time
	schemaWorkers chan struct{}
}

func New(config Config) (http.Handler, error) {
	if config.DB == nil || config.Blobs == nil || config.Auth == nil || config.Seal == nil {
		return nil, errors.New("HTTP service requires catalog, blob storage, authorization and capability signing")
	}
	base, err := url.Parse(config.BaseURL)
	if err != nil || base.User != nil || base.Hostname() == "" || (base.Path != "" && base.Path != "/") ||
		base.RawQuery != "" || base.Fragment != "" || base.Opaque != "" {
		return nil, errors.New("public URL must be an absolute origin without a path, credentials or query")
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && config.AllowLocalHTTP && isLoopback(base.Hostname())) {
		return nil, errors.New("public URL requires HTTPS unless local HTTP was explicitly enabled")
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.UploadLimit == 0 {
		config.UploadLimit = 1 << 30
	}
	base.Path = ""
	s := &server{config: config, base: base, router: http.NewServeMux(), now: time.Now,
		schemaWorkers: make(chan struct{}, 2)}
	s.routes()
	return s, nil
}

func isLoopback(host string) bool {
	addr := net.ParseIP(host)
	return host == "localhost" || addr != nil && addr.IsLoopback()
}

func (s *server) routes() {
	m := s.router
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "live"})
	})
	m.HandleFunc("GET /readyz", s.readiness)
	m.HandleFunc("GET /.well-known/terraform.json", s.discovery)
	m.HandleFunc("GET /v1/modules/{namespace}/{name}/{system}/versions", s.moduleVersions)
	m.HandleFunc("GET /v1/modules/{namespace}/{name}/{system}/{version}/download", s.moduleDownload)
	m.HandleFunc("GET /v1/providers/{namespace}/{name}/versions", s.providerVersions)
	m.HandleFunc("GET /v1/providers/{namespace}/{name}/{version}/download/{os}/{arch}", s.providerDownload)
	m.HandleFunc("GET /mirror/{origin}/{namespace}/{name}/{filename}", s.mirror)
	m.HandleFunc("GET /downloads/{ticket}/{name}", s.download)
	m.HandleFunc("GET /api/v1/catalog", s.catalog)
	m.HandleFunc("GET /api/v1/releases", s.listReleases)
	m.HandleFunc("GET /api/v1/releases/{id}", s.release)
	m.HandleFunc("GET /api/v1/releases/{id}/documentation", s.moduleDocumentation)
	m.HandleFunc("GET /api/v1/releases/{id}/delivery-status", s.deliveryStatus)
	m.HandleFunc("GET /api/v1/releases/{id}/attestations", s.artifactAttestations)
	m.HandleFunc("GET /api/v1/releases/{id}/attestations/{record}", s.artifactAttestationDocument)
	m.HandleFunc("POST /api/v1/releases/{id}/attestations", s.recordArtifactAttestation)
	m.HandleFunc("GET /api/v1/releases/{id}/deployments", s.deploymentObservations)
	m.HandleFunc("POST /api/v1/releases/{id}/deployments", s.recordDeployment)
	m.HandleFunc("GET /api/v1/releases/{id}/provider-schema", s.getProviderSchemas)
	m.HandleFunc("POST /api/v1/releases/{id}/provider-schema", s.recordProviderSchema)
	m.HandleFunc("GET /api/v1/provider-schema/compare", s.compareProviderSchemas)
	m.HandleFunc("GET /api/v1/compare", s.compare)
	m.HandleFunc("GET /api/v1/whoami", s.whoami)
	m.HandleFunc("GET /auth/oidc/start", s.oidcStart)
	m.HandleFunc("GET /auth/oidc/callback", s.oidcCallback)
	m.HandleFunc("POST /api/v1/auth/workload", s.workloadExchange)
	m.HandleFunc("POST /api/v1/session", s.login)
	m.HandleFunc("DELETE /api/v1/session", s.logout)
	m.HandleFunc("GET /api/v1/status", s.status)
	m.HandleFunc("GET /api/v1/mirror-intents", s.mirrorIntents)
	m.HandleFunc("GET /api/v1/mirror-intents/{id}", s.mirrorIntent)
	m.HandleFunc("POST /api/v1/mirror-intents/{id}/sync", s.syncMirror)
	m.HandleFunc("GET /api/v1/recovery", s.recoveryStatus)
	m.HandleFunc("GET /api/v1/vcs/jobs", s.vcsJobs)
	m.HandleFunc("GET /api/v1/vcs/jobs/{id}", s.vcsJob)
	m.HandleFunc("POST /hooks/github", s.githubWebhook)
	m.HandleFunc("PUT /api/v1/namespaces/{ns}", s.configureNamespace)
	m.HandleFunc("GET /api/v1/namespaces/{ns}", s.getNamespace)
	m.HandleFunc("GET /api/v1/namespaces/{ns}/audit", s.audit)
	m.HandleFunc("GET /api/v1/audit/system", s.systemAudit)
	m.HandleFunc("POST /api/v1/releases", s.stage)
	m.HandleFunc("POST /api/v1/releases/{id}/promote", s.promote)
	m.HandleFunc("POST /api/v1/releases/{id}/revoke", s.revoke)
	m.HandleFunc("POST /api/v1/releases/{id}/deprecate", s.deprecate)
	m.HandleFunc("POST /api/v1/releases/{id}/evidence", s.recordEvidence)
	m.HandleFunc("GET /", s.web)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.config.StorageID != "" {
		r = r.WithContext(catalog.WithMigrationStore(r.Context(), s.config.StorageID))
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' data:")
	if s.base.Scheme == "https" {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	w.Header().Set("Cache-Control", "no-store")
	if requiresRecoveryCheck(r.URL.Path) {
		if !s.recoveryAllowed(w, r) {
			return
		}
		if safeMethod(r.Method) && !strings.HasPrefix(r.URL.Path, "/downloads/") {
			response := w
			w = &policyResponse{ResponseWriter: response, check: func() bool { return s.recoveryAllowed(response, r) }}
		}
	}

	if strings.HasPrefix(r.URL.Path, "/downloads/") || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" ||
		r.URL.Path == "/.well-known/terraform.json" || r.URL.Path == "/hooks/github" {
		s.router.ServeHTTP(w, r)
		return
	}
	if origin := r.Header.Get("Origin"); !safeMethod(r.Method) && origin != "" && origin != s.base.String() {
		writeProblem(w, http.StatusForbidden, "invalid_origin", "Use the registry's configured web origin.")
		return
	}
	p, credential, err := s.authenticate(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, "invalid_credential", "Registry credential is invalid or expired.")
		return
	}
	if credential == "cookie" && !safeMethod(r.Method) && r.Header.Get("Origin") != s.base.String() {
		writeProblem(w, http.StatusForbidden, "invalid_origin", "Session writes require the registry origin.")
		return
	}
	s.router.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

type principalKey struct{}

func principal(r *http.Request) access.Principal {
	p, _ := r.Context().Value(principalKey{}).(access.Principal)
	return p
}

type session struct {
	Identity string `json:"id"`
	Expires  int64  `json:"exp"`
}

func (s *server) authenticate(r *http.Request) (access.Principal, string, error) {
	if value := r.Header.Get("Authorization"); value != "" {
		scheme, token, ok := strings.Cut(value, " ")
		if ok && strings.EqualFold(scheme, "Bearer") {
			if p, valid := s.config.Auth.Resolve(token); valid {
				return p, "bearer", nil
			}
			var runtime session
			if s.config.Seal.Decode("workload:"+s.base.Host, token, &runtime) && strings.HasPrefix(runtime.Identity, "oidc:workload:") {
				if p, valid := s.resolveIdentity(runtime.Identity, time.Unix(runtime.Expires, 0)); valid {
					return p, "bearer", nil
				}
			}
		}
		return access.Principal{}, "", errors.New("invalid bearer")
	}
	if cookie, err := r.Cookie(cookieName); err == nil {
		var sess session
		if s.config.Seal.Decode(s.sessionPurpose(), cookie.Value, &sess) && s.now().Unix() < sess.Expires {
			if p, valid := s.resolveIdentity(sess.Identity, time.Unix(sess.Expires, 0)); valid {
				return p, "cookie", nil
			}
		}
	}
	return access.Principal{}, "", nil
}

func (s *server) web(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/v1/") ||
		strings.HasPrefix(r.URL.Path, "/downloads/") || strings.HasPrefix(r.URL.Path, "/mirror/") ||
		strings.HasPrefix(r.URL.Path, "/hooks/") {
		writeProblem(w, http.StatusNotFound, "not_found", "Endpoint not found.")
		return
	}
	if s.config.Web == nil {
		http.Error(w, "InfraCairn web assets are unavailable. Build the web application and configure INFRACAIRN_WEB_ROOT.", http.StatusServiceUnavailable)
		return
	}
	asset := strings.TrimPrefix(r.URL.Path, "/")
	if asset == "" {
		asset = "index.html"
	}
	if !fs.ValidPath(asset) {
		http.NotFound(w, r)
		return
	}
	if _, err := fs.Stat(s.config.Web, asset); err == nil {
		http.ServeFileFS(w, r, s.config.Web, asset)
		return
	}
	if path.Ext(asset) != "" {
		http.NotFound(w, r)
		return
	}
	http.ServeFileFS(w, r, s.config.Web, "index.html")
}

type problem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeProblem(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, problem{code, message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dest any, limit int64) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("expected an application/json body")
	}
	return decode(http.MaxBytesReader(w, r.Body, limit), dest)
}

func decode(reader io.Reader, dest any) error {
	d := json.NewDecoder(reader)
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return err
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("request must contain exactly one JSON value")
	}
	return nil
}

func (s *server) failure(w http.ResponseWriter, err error) {
	var promotion *catalog.PromotionBlocked
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		writeProblem(w, http.StatusNotFound, "not_found", "Resource not found.")
	case errors.Is(err, catalog.ErrConflict):
		writeProblem(w, http.StatusConflict, "content_conflict", "This identity already refers to different content.")
	case errors.Is(err, catalog.ErrState):
		writeProblem(w, http.StatusConflict, "invalid_state", "The release state does not permit this operation.")
	case errors.As(err, &promotion):
		writeJSON(w, http.StatusUnprocessableEntity, struct {
			problem
			Profiles []catalog.ProfileBlock `json:"profiles"`
		}{problem{"evidence_required", "Resolve the listed compatibility profiles before promotion."}, promotion.Profiles})
	case errors.Is(err, catalog.ErrEvidence):
		writeProblem(w, http.StatusUnprocessableEntity, "evidence_required", "Required evidence is absent, invalid or expired.")
	case errors.Is(err, catalog.ErrRecoverySealed):
		writeProblem(w, http.StatusConflict, "sealed_recovery", "The restored catalog is read-only. Import a verified successor checkpoint to update it.")
	case errors.Is(err, catalog.ErrRecoveryTrust):
		writeProblem(w, http.StatusServiceUnavailable, "recovery_trust_required", "This catalog needs a matching independent recovery checkpoint.")
	case errors.Is(err, catalog.ErrRecoveryLease):
		writeProblem(w, http.StatusServiceUnavailable, "recovery_lease_invalid", "The recovery policy lease is outside its validity window.")
	case errors.Is(err, catalog.ErrMigrationFrozen):
		writeProblem(w, http.StatusConflict, "storage_publish_frozen", "Storage cutover is in progress. Existing versions remain available on the active store.")
	case errors.Is(err, catalog.ErrMigrationStore):
		writeProblem(w, http.StatusServiceUnavailable, "storage_target_changed", "This replica needs the catalog's current active storage configuration.")
	default:
		s.config.Logger.Error("registry operation failed", "error_type", fmt.Sprintf("%T", err))
		writeProblem(w, http.StatusServiceUnavailable, "operation_unavailable", "The registry could not complete this operation. Retry or check operator diagnostics.")
	}
}
