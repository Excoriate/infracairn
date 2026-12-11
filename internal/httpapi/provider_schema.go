package httpapi

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/providerschema"
)

func schemaScope(r *http.Request) catalog.ProviderSchemaScope {
	q := r.URL.Query()
	return catalog.ProviderSchemaScope{OS: q.Get("os"), Arch: q.Get("arch"),
		Engine: q.Get("engine"), EngineVersion: q.Get("engine_version")}
}

func (s *server) getProviderSchemas(w http.ResponseWriter, r *http.Request) {
	release, ok := s.authorizedRelease(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	if release.Manifest.Kind == catalog.Module {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	scope := schemaScope(r)
	if scope == (catalog.ProviderSchemaScope{}) {
		items, err := s.config.DB.ProviderSchemas(r.Context(), release.ID)
		if err != nil {
			s.failure(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schemas": items})
		return
	}
	if !scope.Validate() {
		writeProblem(w, http.StatusBadRequest, "invalid_schema_scope", "Choose the platform, engine and exact engine version.")
		return
	}
	items := []json.RawMessage{}
	document, err := s.config.DB.ProviderSchema(r.Context(), release.ID, scope)
	if err == nil {
		items = append(items, document)
	} else if !errors.Is(err, catalog.ErrNotFound) {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schemas": items})
}

func (s *server) recordProviderSchema(w http.ResponseWriter, r *http.Request) {
	release, err := s.config.DB.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.failure(w, err)
		return
	}
	p := principal(r)
	if !p.Can(access.Publisher, release.Manifest.Namespace) || release.Manifest.Kind == catalog.Module {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	if release.Access == catalog.Revoked {
		s.failure(w, catalog.ErrState)
		return
	}
	select {
	case s.schemaWorkers <- struct{}{}:
		defer func() { <-s.schemaWorkers }()
	default:
		writeProblem(w, http.StatusTooManyRequests, "schema_processing_busy", "Read the current release schema before trying again.")
		return
	}
	var input providerschema.Submission
	if err := decodeJSON(w, r, &input, providerschema.MaxSubmissionBytes); err != nil {
		writeProblem(w, http.StatusBadRequest, "invalid_provider_schema", "Provide a bounded provider schema observation and its exact artifact identity.")
		return
	}
	result, err := providerschema.Project(release, s.base.Host, input)
	if err != nil {
		writeProblem(w, http.StatusUnprocessableEntity, "provider_schema_unverified", "Check the source, platform, engine and admitted archive digest.")
		return
	}
	summary := catalog.ProviderSchemaSummary{
		ProviderSchemaScope: catalog.ProviderSchemaScope{OS: result.OS, Arch: result.Arch,
			Engine: result.Engine, EngineVersion: result.EngineVersion},
		ReleaseID: result.ReleaseID, ArchiveSHA256: result.ArchiveSHA256, SchemaSHA256: result.SchemaSHA256,
		Source: result.Source, FormatVersion: result.FormatVersion,
		Symbols: providerSearchSymbols(result),
	}
	projection, err := json.Marshal(result)
	if err != nil {
		s.failure(w, err)
		return
	}
	created, err := s.config.DB.PutProviderSchema(r.Context(), summary, projection, p.Actor)
	if err != nil {
		s.failure(w, err)
		return
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	writeJSON(w, code, map[string]any{"recorded": created, "release_id": result.ReleaseID, "schema_sha256": result.SchemaSHA256})
}

func providerSearchSymbols(p providerschema.Projection) string {
	var names []string
	for _, section := range []map[string]*providerschema.Schema{p.Resources, p.DataSources, p.EphemeralResources} {
		names = append(names, slices.Collect(maps.Keys(section))...)
	}
	return catalog.CompactProviderSymbols(names)
}

func (s *server) compareProviderSchemas(w http.ResponseWriter, r *http.Request) {
	scope := schemaScope(r)
	if !scope.Validate() {
		writeProblem(w, http.StatusBadRequest, "invalid_schema_scope", "Choose the platform, engine and exact engine version.")
		return
	}
	q := r.URL.Query()
	before, ok := s.authorizedRelease(w, r, q.Get("before"))
	if !ok {
		return
	}
	after, ok := s.authorizedRelease(w, r, q.Get("after"))
	if !ok {
		return
	}
	if before.Manifest.Address != after.Manifest.Address || before.Manifest.Kind == catalog.Module || before.ID == after.ID {
		writeProblem(w, http.StatusUnprocessableEntity, "incompatible_schema_comparison", "Choose two releases of the same provider.")
		return
	}
	var projected [2]providerschema.Projection
	for index, id := range []string{before.ID, after.ID} {
		data, err := s.config.DB.ProviderSchema(r.Context(), id, scope)
		if errors.Is(err, catalog.ErrNotFound) {
			writeProblem(w, http.StatusUnprocessableEntity, "provider_schema_unavailable", "One or both releases have no schema for the selected platform and engine.")
			return
		}
		if err != nil {
			s.failure(w, err)
			return
		}
		if err := json.Unmarshal(data, &projected[index]); err != nil {
			s.failure(w, err)
			return
		}
	}
	result, err := providerschema.Compare(projected[0], projected[1])
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
