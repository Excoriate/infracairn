package httpapi

import (
	"errors"
	"mime"
	"net/http"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/adoption"
	"github.com/Excoriate/infracairn/internal/attestation"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func (s *server) artifactAttestations(w http.ResponseWriter, r *http.Request) {
	release, ok := s.authorizedRelease(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	documents, err := s.config.DB.ArtifactAttestations(r.Context(), release.ID)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attestations": documents})
}

func (s *server) artifactAttestationDocument(w http.ResponseWriter, r *http.Request) {
	release, ok := s.authorizedRelease(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	document, err := s.config.DB.ArtifactAttestation(r.Context(), release.ID, r.PathValue("record"))
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, document)
}

func (s *server) recordArtifactAttestation(w http.ResponseWriter, r *http.Request) {
	release, err := s.config.DB.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failure(w, err)
		return
	}
	p := principal(r)
	if !p.Can(access.Publisher, release.Manifest.Namespace) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	var statement attestation.Submission
	if err := decodeJSON(w, r, &statement, attestation.MaxSubmissionBytes); err != nil || statement.ReleaseID != release.ID {
		writeProblem(w, http.StatusBadRequest, "invalid_artifact_attestation", "Provide a bounded attestation for the selected release.")
		return
	}
	receipt, created, err := s.config.DB.RecordArtifactAttestation(r.Context(), statement, s.config.AttestationKeys, p.Actor)
	switch {
	case errors.Is(err, attestation.ErrTrust), errors.Is(err, attestation.ErrFormat), errors.Is(err, attestation.ErrBinding),
		errors.Is(err, attestation.ErrSignature):
		writeProblem(w, http.StatusUnprocessableEntity, "artifact_attestation_unverified",
			"Check the signing key, document format, exact release and artifact digest.")
	case err != nil:
		s.failure(w, err)
	default:
		code := http.StatusOK
		if created {
			code = http.StatusCreated
		}
		writeJSON(w, code, map[string]any{"attestation": receipt, "recorded": created})
	}
}

func (s *server) deploymentObservations(w http.ResponseWriter, r *http.Request) {
	release, err := s.config.DB.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failure(w, err)
		return
	}
	p := principal(r)
	namespace := release.Manifest.Namespace
	filter := ""
	if !p.Can(access.Approver, namespace) && !p.Can(access.NamespaceAdmin, namespace) {
		if !p.Can(access.DeploymentReporter, namespace) {
			s.failure(w, catalog.ErrNotFound)
			return
		}
		filter = p.ID
	}
	reports, err := s.config.DB.DeploymentObservations(r.Context(), release.ID, filter)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployments": reports})
}

func (s *server) recordDeployment(w http.ResponseWriter, r *http.Request) {
	release, err := s.config.DB.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failure(w, err)
		return
	}
	p := principal(r)
	if !p.Can(access.DeploymentReporter, release.Manifest.Namespace) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeProblem(w, http.StatusBadRequest, "invalid_deployment_observation", "Provide a bounded signed JSON summary.")
		return
	}
	report, err := adoption.DecodeReport(http.MaxBytesReader(w, r.Body, adoption.MaxReportBytes))
	if err != nil || report.Release.ReleaseID != release.ID || report.Origin != s.base.String() ||
		report.Namespace != release.Manifest.Namespace {
		writeProblem(w, http.StatusBadRequest, "invalid_deployment_observation", "Provide a signed summary for the exact release and origin.")
		return
	}
	for _, policy := range s.config.AdoptionPolicies {
		if policy.Origin == report.Origin && policy.Namespace == report.Namespace && policy.PrincipalID == p.ID &&
			policy.Workflow == report.Workflow && policy.Profile == report.Profile && policy.Target == report.Target {
			receipt, created, err := s.config.DB.RecordDeployment(r.Context(), report, policy, p.ID, p.Actor)
			switch {
			case errors.Is(err, adoption.ErrFormat), errors.Is(err, adoption.ErrBinding), errors.Is(err, adoption.ErrTrust),
				errors.Is(err, adoption.ErrSignature), errors.Is(err, adoption.ErrFreshness):
				writeProblem(w, http.StatusUnprocessableEntity, "deployment_observation_unverified",
					"Check the exact published artifact, workflow enrollment, signature and observation time.")
			case err != nil:
				s.failure(w, err)
			default:
				code := http.StatusOK
				if created {
					code = http.StatusCreated
				}
				writeJSON(w, code, map[string]any{"deployment": receipt, "recorded": created})
			}
			return
		}
	}
	s.failure(w, catalog.ErrNotFound)
}
