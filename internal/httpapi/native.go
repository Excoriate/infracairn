package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

func (s *server) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"modules.v1": "/v1/modules/", "providers.v1": "/v1/providers/",
	})
}

func address(r *http.Request, kind catalog.Kind) catalog.Address {
	return catalog.Address{Kind: kind, Namespace: r.PathValue("namespace"), Name: r.PathValue("name"),
		System: r.PathValue("system"), Origin: r.PathValue("origin")}
}

func visible(release catalog.Release, p access.Principal) bool {
	ns := release.Manifest.Namespace
	switch release.Access {
	case catalog.Active:
		return release.NamespaceOpen || p.Can(access.Reader, ns)
	case catalog.Candidate:
		return p.CanPreview(ns, release.ID)
	default:
		return false
	}
}

func administrable(release catalog.Release, p access.Principal) bool {
	ns := release.Manifest.Namespace
	return p.Can(access.Publisher, ns) || p.Can(access.Approver, ns)
}

func (s *server) visibleVersions(w http.ResponseWriter, r *http.Request, a catalog.Address, preview bool) ([]catalog.Release, bool) {
	if err := a.Validate(); err != nil {
		s.failure(w, catalog.ErrNotFound)
		return nil, false
	}
	p := principal(r)
	var candidateID string
	if preview {
		for _, id := range p.Preview {
			candidate, err := s.config.DB.Get(r.Context(), id)
			if err == nil && candidate.Manifest.Address == a && p.CanPreview(a.Namespace, id) {
				candidateID = id
				break
			}
		}
	}
	found, err := s.config.DB.Versions(r.Context(), a, candidateID)
	if err != nil {
		s.failure(w, err)
		return nil, false
	}
	result := make([]catalog.Release, 0, len(found))
	for _, v := range found {
		if visible(v, p) {
			result = append(result, v)
		}
	}
	if len(result) == 0 {
		s.failure(w, catalog.ErrNotFound)
		return nil, false
	}
	sortReleases(result)
	return result, true
}

func (s *server) nativeRelease(w http.ResponseWriter, r *http.Request, a catalog.Address, v string, preview bool) (catalog.Release, bool) {
	if err := a.Validate(); err != nil {
		s.failure(w, catalog.ErrNotFound)
		return catalog.Release{}, false
	}
	result, err := s.config.DB.AtVersion(r.Context(), a, v)
	if err != nil {
		s.failure(w, err)
		return catalog.Release{}, false
	}
	if !visible(result, principal(r)) || !preview && result.Access != catalog.Active {
		s.failure(w, catalog.ErrNotFound)
		return catalog.Release{}, false
	}
	return result, true
}

func (s *server) moduleVersions(w http.ResponseWriter, r *http.Request) {
	releases, ok := s.visibleVersions(w, r, address(r, catalog.Module), true)
	if !ok {
		return
	}
	versions := make([]map[string]string, 0, len(releases))
	for _, release := range releases {
		versions = append(versions, map[string]string{"version": release.Manifest.Version})
	}
	writeJSON(w, http.StatusOK, map[string]any{"modules": []any{map[string]any{"versions": versions}}})
}

func (s *server) moduleDownload(w http.ResponseWriter, r *http.Request) {
	release, ok := s.nativeRelease(w, r, address(r, catalog.Module), r.PathValue("version"), true)
	if !ok {
		return
	}
	if release.Manifest.Archive == nil {
		s.failure(w, errors.New("missing archive in admitted module"))
		return
	}
	location, err := s.location(release, *release.Manifest.Archive, principal(r))
	if err != nil {
		s.failure(w, err)
		return
	}
	if release.Manifest.ModuleSubdir != "" {
		location += "//" + release.Manifest.ModuleSubdir
	}
	w.Header().Set("X-Terraform-Get", location)
	w.WriteHeader(http.StatusNoContent)
}

type platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

type providerVersion struct {
	Version   string     `json:"version"`
	Protocols []string   `json:"protocols"`
	Platforms []platform `json:"platforms"`
}

func (s *server) providerVersions(w http.ResponseWriter, r *http.Request) {
	releases, ok := s.visibleVersions(w, r, address(r, catalog.Provider), true)
	if !ok {
		return
	}
	versions := make([]providerVersion, 0, len(releases))
	for _, release := range releases {
		v := providerVersion{Version: release.Manifest.Version, Protocols: release.Manifest.Protocols}
		for _, p := range release.Manifest.Platforms {
			v.Platforms = append(v.Platforms, platform{p.OS, p.Arch})
		}
		versions = append(versions, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
}

func (s *server) providerDownload(w http.ResponseWriter, r *http.Request) {
	release, ok := s.nativeRelease(w, r, address(r, catalog.Provider), r.PathValue("version"), true)
	if !ok {
		return
	}
	m := release.Manifest
	os, arch := r.PathValue("os"), r.PathValue("arch")
	archive, ok := m.Platform(os, arch)
	if !ok {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	if m.Checksums == nil || m.Signature == nil || m.Key == nil {
		s.failure(w, errors.New("provider integrity metadata missing"))
		return
	}
	p := principal(r)
	download, err := s.location(release, archive, p)
	if err != nil {
		s.failure(w, err)
		return
	}
	sums, err := s.location(release, *m.Checksums, p)
	if err != nil {
		s.failure(w, err)
		return
	}
	signature, err := s.location(release, *m.Signature, p)
	if err != nil {
		s.failure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"protocols": m.Protocols, "os": os, "arch": arch, "filename": archive.Filename,
		"download_url": download, "shasum": archive.SHA256, "shasums_url": sums, "shasums_signature_url": signature,
		"signing_keys": map[string]any{"gpg_public_keys": []any{map[string]string{"key_id": m.Key.ID, "ascii_armor": m.Key.Armor}}},
	})
}

func (s *server) mirror(w http.ResponseWriter, r *http.Request) {
	a, name := address(r, catalog.Mirror), r.PathValue("filename")
	if name == "index.json" {
		releases, ok := s.visibleVersions(w, r, a, false)
		if !ok {
			return
		}
		versions := make(map[string]struct{}, len(releases))
		for _, release := range releases {
			versions[release.Manifest.Version] = struct{}{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"versions": versions})
		return
	}
	v, ok := strings.CutSuffix(name, ".json")
	if !ok {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	release, found := s.nativeRelease(w, r, a, v, false)
	if !found {
		return
	}
	type mirrorPackage struct {
		URL    string   `json:"url"`
		Hashes []string `json:"hashes"`
	}
	archives := make(map[string]mirrorPackage)
	for _, p := range release.Manifest.Platforms {
		location, err := s.location(release, p.Archive, principal(r))
		if err != nil {
			s.failure(w, err)
			return
		}
		archives[p.OS+"_"+p.Arch] = mirrorPackage{location, []string{"zh:" + p.Archive.SHA256}}
	}
	writeJSON(w, http.StatusOK, map[string]any{"archives": archives})
}

type ticket struct {
	Release    string `json:"release"`
	Digest     string `json:"digest"`
	Filename   string `json:"filename"`
	Authorized string `json:"authorized,omitempty"`
	Expires    int64  `json:"expires"`
}

func (s *server) location(release catalog.Release, artifact catalog.Artifact, identity access.Principal) (string, error) {
	expiry := s.now().Add(10 * time.Minute)
	if !identity.ExpiresAt.IsZero() && identity.ExpiresAt.Before(expiry) {
		expiry = identity.ExpiresAt
	}
	t := ticket{Release: release.ID, Digest: artifact.SHA256, Filename: artifact.Filename, Expires: expiry.Unix()}
	if !release.NamespaceOpen || release.Access == catalog.Candidate {
		t.Authorized = identity.ID
	}
	raw, err := s.config.Seal.Encode("download:"+s.base.Host, t)
	if err != nil {
		return "", err
	}
	return s.base.String() + "/downloads/" + raw + "/" + artifact.Filename, nil
}

func (s *server) download(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	var t ticket
	if !s.config.Seal.Decode("download:"+s.base.Host, r.PathValue("ticket"), &t) ||
		t.Expires <= s.now().Unix() || t.Filename != r.PathValue("name") {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	release, err := s.config.DB.Get(r.Context(), t.Release)
	if err != nil {
		s.failure(w, err)
		return
	}
	p := access.Principal{}
	if t.Authorized != "" {
		var ok bool
		p, ok = s.resolveIdentity(t.Authorized, time.Unix(t.Expires, 0))
		if !ok {
			s.failure(w, catalog.ErrNotFound)
			return
		}
	}
	if !visible(release, p) {
		s.failure(w, catalog.ErrNotFound)
		return
	}
	for _, artifact := range release.Manifest.Artifacts() {
		if artifact.Filename == t.Filename && artifact.SHA256 == t.Digest {
			s.serveArtifact(w, r, artifact)
			return
		}
	}
	s.failure(w, catalog.ErrNotFound)
}

func (s *server) serveArtifact(w http.ResponseWriter, r *http.Request, a catalog.Artifact) {
	reader, err := s.config.Blobs.Open(r.Context(), a.SHA256)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			writeProblem(w, http.StatusServiceUnavailable, "artifact_unavailable", "The release exists but its archive is unavailable.")
			return
		}
		s.failure(w, err)
		return
	}
	defer reader.Close()
	if !s.recoveryAllowed(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+a.Filename+`"`)
	if seeker, ok := reader.(io.ReadSeeker); ok {
		http.ServeContent(w, r, a.Filename, time.Time{}, seeker)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(a.Size, 10))
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, reader)
	}
}
