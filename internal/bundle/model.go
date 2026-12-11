// Package bundle moves signed, immutable registry data between blob stores.
// It verifies transfer authority, completeness and bytes before returning a
// manifest that a caller may consider for admission.
package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
)

const (
	SchemaVersion   = 1
	MaxManifestSize = 16 << 20
	MaxObjects      = 4096
	MaxObjectSize   = 1 << 30
	MaxPayloadSize  = 64 << 30
	MaxLease        = 7 * 24 * time.Hour
	DefaultLease    = 24 * time.Hour
)

var (
	ErrFormat      = errors.New("invalid or unsupported bundle format")
	ErrTrust       = errors.New("bundle trust verification failed")
	ErrCheckpoint  = errors.New("bundle policy checkpoint is not admissible")
	ErrClosure     = errors.New("install set dependency closure is unproved")
	ErrBlob        = errors.New("bundle artifact verification failed")
	safeID         = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	artifactDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	targetName     = regexp.MustCompile(`^[a-z0-9-]+_[a-z0-9-]+$`)
	dnsLabel       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type Manifest struct {
	SchemaVersion int                 `json:"schema_version"`
	Registry      string              `json:"registry"`
	Scope         string              `json:"scope"`
	Origin        string              `json:"origin"`
	Checkpoint    Checkpoint          `json:"checkpoint"`
	Namespaces    []catalog.Namespace `json:"namespaces"`
	Releases      []catalog.Release   `json:"releases"`
	Evidence      []ReleaseEvidence   `json:"evidence,omitempty"`
	InstallSet    *InstallSet         `json:"install_set,omitempty"`
	signerID      string
	signerSHA256  string
}

// VerifiedSigner identifies the independently trusted public key that verified
// the transfer. It is populated only on a successful Import or Verify.
func (m Manifest) VerifiedSigner() (id, publicKeySHA256 string) {
	return m.signerID, m.signerSHA256
}

// Checkpoint states the policy known at a transfer cutoff. The operator pins
// its exact digest independently of the transferred archive.
type Checkpoint struct {
	Registry       string    `json:"registry"`
	Scope          string    `json:"scope"`
	Origin         string    `json:"origin"`
	Epoch          uint64    `json:"epoch"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	PolicySHA256   string    `json:"policy_sha256"`
	AuditSHA256    string    `json:"audit_sha256"`
	RevokedRelease []string  `json:"revoked_releases"`
}

type ReleaseEvidence struct {
	ReleaseID string             `json:"release_id"`
	Records   []catalog.Evidence `json:"records"`
}

type Signer struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
}

type Trust struct {
	Registry         string
	Scope            string
	Origin           string
	Keys             map[string]ed25519.PublicKey
	CheckpointSHA256 string
	MinimumEpoch     uint64
	Now              time.Time
	MaxPolicyAge     time.Duration
}

type object struct {
	digest  string
	size    int64
	modules []catalog.Manifest
}

// NamespacePolicyDigest is the SHA-256 of the canonical v1 namespace policy.
func NamespacePolicyDigest(namespaces []catalog.Namespace) (string, error) {
	before := slices.Clone(namespaces)
	seen := map[string]bool{}
	for i, ns := range before {
		if ns.Validate() != nil || seen[ns.Name] {
			return "", fmt.Errorf("%w: invalid or duplicate namespace policy", ErrFormat)
		}
		seen[ns.Name] = true
		before[i].RequiredProfiles = sortedStrings(ns.RequiredProfiles)
	}
	slices.SortFunc(before, func(a, b catalog.Namespace) int { return strings.Compare(a.Name, b.Name) })
	body, err := json.Marshal(before)
	if err != nil {
		return "", err
	}
	return catalog.Digest(body), nil
}

// CheckpointDigest returns the independent trust input for an exact cutoff.
// An importer must obtain this value through a channel it already trusts.
func CheckpointDigest(c Checkpoint) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	body, err := json.Marshal(c.normalize())
	if err != nil {
		return "", err
	}
	return catalog.Digest(body), nil
}

func (c Checkpoint) validate() error {
	if !safeID.MatchString(c.Registry) || !safeID.MatchString(c.Scope) || !validOrigin(c.Origin) ||
		c.Epoch == 0 || c.IssuedAt.IsZero() || !c.ExpiresAt.After(c.IssuedAt) ||
		c.ExpiresAt.Sub(c.IssuedAt) > MaxLease || !artifactDigest.MatchString(c.PolicySHA256) ||
		!artifactDigest.MatchString(c.AuditSHA256) || len(c.RevokedRelease) > MaxObjects {
		return fmt.Errorf("%w: malformed identity, policy, epoch or time window", ErrCheckpoint)
	}
	seen := map[string]bool{}
	for _, id := range c.RevokedRelease {
		if !artifactDigest.MatchString(id) || seen[id] {
			return fmt.Errorf("%w: invalid or duplicate revocation", ErrCheckpoint)
		}
		seen[id] = true
	}
	return nil
}

func (c Checkpoint) normalize() Checkpoint {
	c.IssuedAt, c.ExpiresAt = c.IssuedAt.UTC(), c.ExpiresAt.UTC()
	c.RevokedRelease = sortedStrings(c.RevokedRelease)
	return c
}

// CheckpointValid checks the local policy lease for an already authenticated
// checkpoint. Call it with a fresh trusted time at admission and delivery.
// It does not authenticate a manifest or its artifacts.
func (t Trust) CheckpointValid(c Checkpoint) error {
	if t.Registry != c.Registry || t.Scope != c.Scope || t.Origin != c.Origin {
		return fmt.Errorf("%w: unexpected registry, scope or origin", ErrTrust)
	}
	if t.Now.IsZero() || !artifactDigest.MatchString(t.CheckpointSHA256) || t.MinimumEpoch == 0 {
		return fmt.Errorf("%w: independent checkpoint digest, epoch floor and trusted clock are required", ErrTrust)
	}
	age := t.MaxPolicyAge
	if age == 0 {
		age = DefaultLease
	}
	if age < 0 || age > MaxLease || c.Epoch < t.MinimumEpoch || t.Now.Before(c.IssuedAt) ||
		!t.Now.Before(c.ExpiresAt) || t.Now.Sub(c.IssuedAt) >= age {
		return fmt.Errorf("%w: stale, future or below minimum epoch", ErrCheckpoint)
	}
	digest, err := CheckpointDigest(c)
	if err != nil {
		return err
	}
	if digest != t.CheckpointSHA256 {
		return fmt.Errorf("%w: unexpected independent checkpoint digest", ErrCheckpoint)
	}
	return nil
}

func (m Manifest) validate() ([]object, error) {
	if m.SchemaVersion != SchemaVersion || m.Registry != m.Checkpoint.Registry ||
		m.Scope != m.Checkpoint.Scope || m.Origin != m.Checkpoint.Origin ||
		len(m.Namespaces) == 0 || len(m.Namespaces) > 1024 ||
		len(m.Releases) == 0 || len(m.Releases) > MaxObjects || len(m.Evidence) > len(m.Releases) {
		return nil, fmt.Errorf("%w: invalid schema, identity or inventory", ErrFormat)
	}
	if err := m.Checkpoint.validate(); err != nil {
		return nil, err
	}
	policy, err := NamespacePolicyDigest(m.Namespaces)
	if err != nil {
		return nil, err
	}
	if policy != m.Checkpoint.PolicySHA256 {
		return nil, fmt.Errorf("%w: namespace policy does not match checkpoint", ErrCheckpoint)
	}
	namespaces := make(map[string]catalog.Namespace, len(m.Namespaces))
	for _, ns := range m.Namespaces {
		namespaces[ns.Name] = ns
	}
	revoked := make(map[string]bool, len(m.Checkpoint.RevokedRelease))
	for _, id := range m.Checkpoint.RevokedRelease {
		revoked[id] = true
	}
	bodies := map[string]int64{}
	modules := map[string][]catalog.Manifest{}
	releases := make(map[string]catalog.Release, len(m.Releases))
	var size int64
	for _, r := range m.Releases {
		ns, inScope := namespaces[r.Manifest.Namespace]
		if !inScope || ns.Public != r.NamespaceOpen || r.Access != catalog.Active || r.Revocation != "" ||
			r.ID != r.Manifest.ID() || r.PublishedAt.IsZero() || r.CreatedAt.IsZero() ||
			r.PublishedAt.Before(r.CreatedAt) || r.PublishedAt.After(m.Checkpoint.IssuedAt) ||
			catalog.ValidateActor(r.Publisher) != nil || len(r.Annotation) > 2000 {
			return nil, fmt.Errorf("%w: release is not a valid active record in scope", ErrFormat)
		}
		if revoked[r.ID] {
			return nil, fmt.Errorf("%w: release %s is revoked at the checkpoint", ErrCheckpoint, r.ID)
		}
		if _, ok := releases[r.ID]; ok {
			return nil, fmt.Errorf("%w: duplicate release", ErrFormat)
		}
		if err := r.Manifest.Validate(); err != nil {
			return nil, fmt.Errorf("%w: release manifest: %v", ErrFormat, err)
		}
		encoded, err := json.Marshal(r.Manifest.Normalize())
		if err != nil || catalog.Digest(encoded) != r.Digest {
			return nil, fmt.Errorf("%w: release manifest digest mismatch", ErrFormat)
		}
		releases[r.ID] = r
		if r.Manifest.Kind == catalog.Module {
			digest := r.Manifest.Archive.SHA256
			modules[digest] = append(modules[digest], r.Manifest)
		}
		for _, a := range r.Manifest.Artifacts() {
			if prior, ok := bodies[a.SHA256]; ok {
				if prior != a.Size {
					return nil, fmt.Errorf("%w: same digest has different sizes", ErrFormat)
				}
				continue
			}
			if a.Size > MaxObjectSize || size > MaxPayloadSize-a.Size || len(bodies) == MaxObjects {
				return nil, fmt.Errorf("%w: artifact inventory exceeds format limits", ErrFormat)
			}
			bodies[a.SHA256] = a.Size
			size += a.Size
		}
	}
	seenEvidence := map[string]bool{}
	for _, e := range m.Evidence {
		r, ok := releases[e.ReleaseID]
		if !ok || seenEvidence[e.ReleaseID] || len(e.Records) > 200 {
			return nil, fmt.Errorf("%w: invalid evidence inventory", ErrFormat)
		}
		seenEvidence[e.ReleaseID] = true
		seenRuns := map[[3]string]bool{}
		for _, obs := range e.Records {
			run := [3]string{obs.Actor, obs.Profile, obs.RunID}
			if seenRuns[run] || obs.Candidate != r.EvidenceDigest() || obs.ObservedAt.After(m.Checkpoint.IssuedAt) ||
				obs.Validate(obs.ObservedAt) != nil || catalog.ValidateActor(obs.Actor) != nil {
				return nil, fmt.Errorf("%w: invalid evidence record", ErrFormat)
			}
			seenRuns[run] = true
		}
	}
	if m.InstallSet != nil {
		if err := m.InstallSet.validate(m.Origin, releases); err != nil {
			return nil, err
		}
	}
	objects := make([]object, 0, len(bodies))
	for digest, n := range bodies {
		objects = append(objects, object{digest, n, modules[digest]})
	}
	slices.SortFunc(objects, func(a, b object) int { return strings.Compare(a.digest, b.digest) })
	return objects, nil
}

func (m Manifest) normalize() Manifest {
	m.Checkpoint = m.Checkpoint.normalize()
	m.Namespaces = slices.Clone(m.Namespaces)
	for i, ns := range m.Namespaces {
		ns.RequiredProfiles = sortedStrings(ns.RequiredProfiles)
		m.Namespaces[i] = ns
	}
	slices.SortFunc(m.Namespaces, func(a, b catalog.Namespace) int { return strings.Compare(a.Name, b.Name) })
	m.Releases = slices.Clone(m.Releases)
	for i, r := range m.Releases {
		r.Manifest = r.Manifest.Normalize()
		r.CreatedAt, r.PublishedAt = r.CreatedAt.UTC(), r.PublishedAt.UTC()
		m.Releases[i] = r
	}
	slices.SortFunc(m.Releases, func(a, b catalog.Release) int { return strings.Compare(a.ID, b.ID) })
	m.Evidence = slices.Clone(m.Evidence)
	for i, e := range m.Evidence {
		e.Records = slices.Clone(e.Records)
		for j := range e.Records {
			r := &e.Records[j]
			r.ObservedAt, r.ExpiresAt = r.ObservedAt.UTC(), r.ExpiresAt.UTC()
		}
		slices.SortFunc(e.Records, func(a, b catalog.Evidence) int {
			return strings.Compare(a.Actor+"\x00"+a.Profile+"\x00"+a.RunID, b.Actor+"\x00"+b.Profile+"\x00"+b.RunID)
		})
		m.Evidence[i] = e
	}
	slices.SortFunc(m.Evidence, func(a, b ReleaseEvidence) int { return strings.Compare(a.ReleaseID, b.ReleaseID) })
	if m.InstallSet != nil {
		set := m.InstallSet.normalize()
		m.InstallSet = &set
	}
	return m
}

func sortedStrings(input []string) []string {
	out := append([]string{}, input...)
	slices.Sort(out)
	return out
}

func validOrigin(origin string) bool {
	// Native addresses use a stable DNS handle. Requiring its canonical form
	// avoids changing how stock clients interpret a projected origin.
	if len(origin) > 253 || strings.ToLower(origin) != origin || net.ParseIP(origin) != nil {
		return false
	}
	labels := strings.Split(origin, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validPublicKey(k ed25519.PublicKey) bool {
	if len(k) != ed25519.PublicKeySize {
		return false
	}
	// Reject an empty trust value before verifying the signed manifest.
	var zero [ed25519.PublicKeySize]byte
	return !bytes.Equal(k, zero[:])
}
