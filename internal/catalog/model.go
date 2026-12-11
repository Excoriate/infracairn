package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	version "github.com/hashicorp/go-version"
)

type Kind string

const (
	Module   Kind = "module"
	Provider Kind = "provider"
	Mirror   Kind = "mirror"
)

type State string

const (
	Candidate State = "candidate"
	Active    State = "active"
	Revoked   State = "revoked"
)

var (
	ErrNotFound       = errors.New("record not found")
	ErrConflict       = errors.New("version already identifies different content")
	ErrState          = errors.New("release state does not allow this operation")
	ErrEvidence       = errors.New("required compatibility evidence is absent or unqualified")
	modulePart        = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,62}[a-zA-Z0-9])?$`)
	moduleSystem      = regexp.MustCompile(`^[a-z0-9]{1,64}$`)
	providerPart      = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	providerNamespace = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$`)
	part              = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	host              = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	semver            = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$`)
	protocol          = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	hexDigest         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	filename          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,159}$`)
)

type Address struct {
	Kind      Kind   `json:"kind"`
	Origin    string `json:"origin,omitempty"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	System    string `json:"system,omitempty"`
}

func (a Address) Validate() error {
	switch a.Kind {
	case Module:
		if !ValidNamespace(a.Namespace) || !modulePart.MatchString(a.Name) || !moduleSystem.MatchString(a.System) || a.Origin != "" {
			return errors.New("module requires an installable namespace, name and lowercase alphanumeric system")
		}
	case Provider:
		if !validProviderParts(a) || a.System != "" || a.Origin != "" {
			return errors.New("provider requires a valid namespace and type without a system or upstream host")
		}
	case Mirror:
		if !validProviderParts(a) || a.System != "" || len(a.Origin) > 253 || !host.MatchString(a.Origin) {
			return errors.New("mirror requires a valid namespace and provider type and an upstream DNS name")
		}
	default:
		return errors.New("invalid package kind")
	}
	return nil
}

func ValidNamespace(name string) bool { return modulePart.MatchString(name) }

func validProviderParts(a Address) bool {
	return providerNamespace.MatchString(a.Namespace) && !strings.Contains(a.Namespace, "--") &&
		len(a.Name) <= 63 && providerPart.MatchString(a.Name)
}

func (a Address) Key() string {
	return strings.Join([]string{string(a.Kind), a.Origin, a.Namespace, a.Name, a.System}, "/")
}

type Artifact struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

func (a Artifact) Validate() error {
	if !filename.MatchString(a.Filename) || !hexDigest.MatchString(a.SHA256) || a.Size <= 0 {
		return errors.New("invalid artifact filename, digest or size")
	}
	return nil
}

type Platform struct {
	OS      string   `json:"os"`
	Arch    string   `json:"arch"`
	Archive Artifact `json:"archive"`
}

type SigningKey struct {
	ID          string `json:"key_id"`
	Fingerprint string `json:"fingerprint"`
	Armor       string `json:"ascii_armor"`
}

type Manifest struct {
	Address
	Version      string          `json:"version"`
	ModuleSubdir string          `json:"module_subdir,omitempty"`
	Archive      *Artifact       `json:"archive,omitempty"`
	Platforms    []Platform      `json:"platforms,omitempty"`
	Protocols    []string        `json:"protocols,omitempty"`
	Checksums    *Artifact       `json:"checksums,omitempty"`
	Signature    *Artifact       `json:"signature,omitempty"`
	Key          *SigningKey     `json:"signing_key,omitempty"`
	Title        string          `json:"title,omitempty"`
	Summary      string          `json:"summary,omitempty"`
	Readme       string          `json:"readme,omitempty"`
	Commit       string          `json:"source_commit,omitempty"`
	Repository   string          `json:"repository,omitempty"`
	Contract     json.RawMessage `json:"contract,omitempty"`
}

func (m Manifest) ID() string {
	sum := sha256.Sum256([]byte(m.Address.Key() + "/" + m.Version))
	return hex.EncodeToString(sum[:])
}

func (m Manifest) Normalize() Manifest {
	m.Platforms = slices.Clone(m.Platforms)
	m.Protocols = slices.Clone(m.Protocols)
	slices.SortFunc(m.Platforms, func(a, b Platform) int {
		return strings.Compare(a.OS+"_"+a.Arch, b.OS+"_"+b.Arch)
	})
	slices.Sort(m.Protocols)
	return m
}

func (m Manifest) Validate() error {
	if err := m.Address.Validate(); err != nil {
		return err
	}
	if !semver.MatchString(m.Version) || len(m.Version) > 64 {
		return errors.New("version must be a complete SemVer without a build suffix")
	}
	if _, err := version.NewSemver(m.Version); err != nil {
		return errors.New("invalid version")
	}
	if len(m.Title) > 160 || len(m.Summary) > 4000 || len(m.Readme) > 1<<20 || len(m.Contract) > 4<<20 ||
		len(m.Commit) > 128 || len(m.Repository) > 512 || (len(m.Contract) > 0 && !json.Valid(m.Contract)) {
		return errors.New("release metadata exceeds a limit or is malformed")
	}
	if m.Kind == Module {
		if m.ModuleSubdir != "" {
			if len(m.ModuleSubdir) > 400 || path.Clean(m.ModuleSubdir) != m.ModuleSubdir {
				return errors.New("invalid module subdirectory")
			}
			for _, segment := range strings.Split(m.ModuleSubdir, "/") {
				if !filename.MatchString(segment) {
					return errors.New("invalid module subdirectory")
				}
			}
		}
		if m.Archive == nil || !strings.HasSuffix(m.Archive.Filename, ".zip") && !strings.HasSuffix(m.Archive.Filename, ".tar.gz") ||
			len(m.Platforms) != 0 || len(m.Protocols) != 0 || m.Checksums != nil || m.Signature != nil || m.Key != nil {
			return errors.New("module requires one ZIP or tar.gz and no provider fields")
		}
		return m.Archive.Validate()
	}
	if m.ModuleSubdir != "" || m.Archive != nil || len(m.Platforms) == 0 || len(m.Platforms) > 64 || m.Checksums == nil || m.Signature == nil || m.Key == nil ||
		len(m.Key.Armor) > 512<<10 || m.Key.ID == "" || m.Key.Fingerprint == "" || len(m.Protocols) == 0 {
		return errors.New("provider requires platforms, protocols, signed checksums and a signing key")
	}
	seen := map[string]bool{}
	for _, p := range m.Platforms {
		target := p.OS + "_" + p.Arch
		if !part.MatchString(p.OS) || !part.MatchString(p.Arch) || strings.Contains(p.OS, "_") || strings.Contains(p.Arch, "_") ||
			seen[target] || !strings.HasSuffix(p.Archive.Filename, "_"+target+".zip") {
			return errors.New("invalid or duplicate provider platform")
		}
		seen[target] = true
	}
	for i, v := range m.Protocols {
		if !protocol.MatchString(v) || slices.Contains(m.Protocols[:i], v) {
			return errors.New("invalid or duplicate provider protocol")
		}
	}
	seen = map[string]bool{}
	for _, a := range m.Artifacts() {
		if err := a.Validate(); err != nil {
			return err
		}
		if seen[a.Filename] {
			return errors.New("duplicate artifact filename")
		}
		seen[a.Filename] = true
	}
	return nil
}

func (m Manifest) Artifacts() []Artifact {
	if m.Archive != nil {
		return []Artifact{*m.Archive}
	}
	var artifacts []Artifact
	for _, p := range m.Platforms {
		artifacts = append(artifacts, p.Archive)
	}
	for _, a := range []*Artifact{m.Checksums, m.Signature} {
		if a != nil {
			artifacts = append(artifacts, *a)
		}
	}
	return artifacts
}

func (m Manifest) Platform(os, arch string) (Artifact, bool) {
	for _, p := range m.Platforms {
		if p.OS == os && p.Arch == arch {
			return p.Archive, true
		}
	}
	return Artifact{}, false
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type Release struct {
	ID            string    `json:"id"`
	Digest        string    `json:"manifest_sha256"`
	Manifest      Manifest  `json:"manifest"`
	Access        State     `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	PublishedAt   time.Time `json:"published_at,omitempty"`
	Annotation    string    `json:"deprecation,omitempty"`
	Revocation    string    `json:"revocation,omitempty"`
	Publisher     string    `json:"publisher"`
	NamespaceOpen bool      `json:"public"`
}

func (r Release) EvidenceDigest() string {
	if r.Manifest.Archive != nil {
		return r.Manifest.Archive.SHA256
	}
	return r.Digest
}

type Namespace struct {
	Name             string           `json:"name"`
	Public           bool             `json:"public"`
	RequiredProfiles []string         `json:"required_profiles"`
	EvidencePolicies []EvidencePolicy `json:"evidence_policies,omitempty"`
}

func (n Namespace) Validate() error {
	if !ValidNamespace(n.Name) || len(n.RequiredProfiles) > 64 || len(n.EvidencePolicies) > 64 {
		return errors.New("invalid namespace or required profile count")
	}
	for i, p := range n.RequiredProfiles {
		if !part.MatchString(p) || slices.Contains(n.RequiredProfiles[:i], p) {
			return errors.New("invalid or duplicate required profile")
		}
	}
	seen := map[string]bool{}
	for _, p := range n.EvidencePolicies {
		if err := p.validate(); err != nil {
			return err
		}
		if seen[p.Profile] || !slices.Contains(n.RequiredProfiles, p.Profile) {
			return errors.New("signed policy must refer to one required profile")
		}
		seen[p.Profile] = true
	}
	return nil
}

type Evidence struct {
	ReleaseID      string    `json:"release_id,omitempty"`
	ObservedDigest string    `json:"observed_sha256,omitempty"`
	Workflow       string    `json:"workflow,omitempty"`
	Signature      string    `json:"signature,omitempty"`
	Profile        string    `json:"profile"`
	Candidate      string    `json:"candidate_sha256"`
	Prior          string    `json:"prior_sha256,omitempty"`
	Lock           string    `json:"lock_sha256"`
	Fixture        string    `json:"fixture_sha256"`
	Engine         string    `json:"engine"`
	EngineVersion  string    `json:"engine_version"`
	Target         string    `json:"target"`
	Test           string    `json:"test_kind"`
	RunID          string    `json:"run_id"`
	Actor          string    `json:"actor,omitempty"`
	Result         string    `json:"result"`
	ObservedAt     time.Time `json:"observed_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (e Evidence) Validate(now time.Time) error {
	if ValidateActor(e.Actor) != nil {
		return errors.New("invalid evidence actor")
	}
	return e.ValidateReport(now)
}

func (e Evidence) ValidateReport(now time.Time) error {
	switch {
	case e.ReleaseID != "" && !hexDigest.MatchString(e.ReleaseID),
		e.ObservedDigest != "" && !hexDigest.MatchString(e.ObservedDigest), len(e.Workflow) > 160, len(e.Signature) > 96,
		!part.MatchString(e.Profile), !hexDigest.MatchString(e.Candidate), !hexDigest.MatchString(e.Lock), !hexDigest.MatchString(e.Fixture),
		e.Prior != "" && !hexDigest.MatchString(e.Prior), e.Engine != "terraform" && e.Engine != "opentofu",
		e.EngineVersion == "" || len(e.EngineVersion) > 64, !part.MatchString(e.Target),
		e.RunID == "" || len(e.RunID) > 128,
		e.Result != "pass" && e.Result != "fail" && e.Result != "unknown",
		e.ObservedAt.IsZero() || e.ObservedAt.After(now.Add(time.Minute)), !e.ExpiresAt.After(now), !e.ExpiresAt.After(e.ObservedAt),
		e.ExpiresAt.Sub(e.ObservedAt) > 30*24*time.Hour:
		return errors.New("invalid test evidence")
	}
	switch e.Test {
	case "validate", "mock", "stateful", "plan":
		return nil
	default:
		return fmt.Errorf("unknown test kind %q", e.Test)
	}
}

type Event struct {
	ID        string    `json:"id"`
	Namespace string    `json:"namespace"`
	ReleaseID string    `json:"release_id,omitempty"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason,omitempty"`
	Time      time.Time `json:"time"`
}
