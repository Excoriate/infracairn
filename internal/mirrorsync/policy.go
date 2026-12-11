// Package mirrorsync imports signed origin provider packages into the mirror catalog.
package mirrorsync

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

var (
	ErrInvalid          = errors.New("invalid mirror sync configuration")
	ErrUnknownIntent    = errors.New("mirror sync intent not found")
	ErrSuppressed       = errors.New("mirror sync suppressed by policy")
	ErrUnavailable      = errors.New("upstream mirror source unavailable")
	ErrUpstreamNotFound = errors.New("upstream does not offer the requested release")
	ErrUnverified       = errors.New("upstream release did not pass mirror verification")
)

type Endpoint struct {
	Origin     string `json:"origin"`
	PathPrefix string `json:"path_prefix"`
}

type Target struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (t Target) String() string { return t.OS + "_" + t.Arch }

// Intent is operator-owned policy for one release. Clients supply only its ID.
type Intent struct {
	ID                 string     `json:"id"`
	Origin             string     `json:"origin"`
	Namespace          string     `json:"namespace"`
	Name               string     `json:"name"`
	Version            string     `json:"version"`
	Platforms          []Target   `json:"platforms"`
	RegistryEndpoints  []Endpoint `json:"registry_endpoints"`
	ArtifactEndpoints  []Endpoint `json:"artifact_endpoints"`
	SignerFingerprints []string   `json:"signer_fingerprints"`
	Suppressed         bool       `json:"suppressed,omitempty"`
}

func (i Intent) Address() catalog.Address {
	return catalog.Address{Kind: catalog.Mirror, Origin: i.Origin, Namespace: i.Namespace, Name: i.Name}
}

type Config struct {
	DB      *catalog.DB
	Blobs   blob.Store
	Intents []Intent
}

type Service struct {
	db        *catalog.DB
	blobs     blob.Store
	intents   map[string]Intent
	transport *upstreamTransport
	slots     chan struct{}
}

func New(config Config) (*Service, error) {
	if config.DB == nil || config.Blobs == nil {
		return nil, fmt.Errorf("%w: catalog and blob store are required", ErrInvalid)
	}
	service := &Service{
		db: config.DB, blobs: config.Blobs, intents: make(map[string]Intent, len(config.Intents)),
		transport: newUpstreamTransport(), slots: make(chan struct{}, 2),
	}
	coordinates := make(map[string]bool, len(config.Intents))
	for _, intent := range config.Intents {
		if err := intent.validate(); err != nil {
			return nil, err
		}
		key := (catalog.Manifest{Address: intent.Address(), Version: intent.Version}).ID()
		if _, exists := service.intents[intent.ID]; exists || coordinates[key] {
			return nil, fmt.Errorf("%w: duplicate intent ID or release coordinate", ErrInvalid)
		}
		coordinates[key] = true
		intent.Platforms = slices.Clone(intent.Platforms)
		slices.SortFunc(intent.Platforms, func(a, b Target) int { return strings.Compare(a.String(), b.String()) })
		intent.RegistryEndpoints = slices.Clone(intent.RegistryEndpoints)
		intent.ArtifactEndpoints = slices.Clone(intent.ArtifactEndpoints)
		intent.SignerFingerprints = slices.Clone(intent.SignerFingerprints)
		for p, fingerprint := range intent.SignerFingerprints {
			intent.SignerFingerprints[p] = strings.ToUpper(fingerprint)
		}
		service.intents[intent.ID] = intent
	}
	return service, nil
}

// Scope resolves a release's original identity for access checks without fetching it.
func (s *Service) Scope(id string) (catalog.Address, bool) {
	intent, ok := s.intents[id]
	if !ok {
		return catalog.Address{}, false
	}
	return intent.Address(), true
}

// IntentView exposes the release scope without egress or signer policy.
type IntentView struct {
	ID         string          `json:"id"`
	Address    catalog.Address `json:"address"`
	Version    string          `json:"version"`
	Platforms  []Target        `json:"platforms"`
	Suppressed bool            `json:"suppressed"`
}

func (s *Service) Intent(id string) (IntentView, bool) {
	intent, ok := s.intents[id]
	if !ok {
		return IntentView{}, false
	}
	return IntentView{
		ID: intent.ID, Address: intent.Address(), Version: intent.Version,
		Platforms: slices.Clone(intent.Platforms), Suppressed: intent.Suppressed,
	}, true
}

func (s *Service) Intents() []IntentView {
	views := make([]IntentView, 0, len(s.intents))
	for id := range s.intents {
		view, _ := s.Intent(id)
		views = append(views, view)
	}
	slices.SortFunc(views, func(a, b IntentView) int { return strings.Compare(a.ID, b.ID) })
	return views
}

const (
	maxTargets      = 16
	maxEndpoints    = 16
	maxFingerprints = 16
)

var intentID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var pathCharacters = regexp.MustCompile(`^/[a-zA-Z0-9._~+@=,/-]*$`)

func ValidIntentID(id string) bool { return intentID.MatchString(id) }

func (i Intent) validate() error {
	if !ValidIntentID(i.ID) || !validHost(i.Origin) {
		return fmt.Errorf("%w: invalid intent ID or provider origin", ErrInvalid)
	}
	if len(i.Platforms) == 0 || len(i.Platforms) > maxTargets {
		return fmt.Errorf("%w: intent %q needs 1 to %d platforms", ErrInvalid, i.ID, maxTargets)
	}
	if len(i.SignerFingerprints) == 0 || len(i.SignerFingerprints) > maxFingerprints {
		return fmt.Errorf("%w: intent %q needs 1 to %d signer fingerprints", ErrInvalid, i.ID, maxFingerprints)
	}
	seen := map[string]bool{}
	for _, fingerprint := range i.SignerFingerprints {
		normalized := strings.ToUpper(fingerprint)
		_, err := hex.DecodeString(normalized)
		if err != nil || len(normalized) != 40 && len(normalized) != 64 || seen[normalized] {
			return fmt.Errorf("%w: intent %q has an invalid or duplicate full fingerprint", ErrInvalid, i.ID)
		}
		seen[normalized] = true
	}
	for _, endpoints := range [][]Endpoint{i.RegistryEndpoints, i.ArtifactEndpoints} {
		if len(endpoints) == 0 || len(endpoints) > maxEndpoints {
			return fmt.Errorf("%w: intent %q needs 1 to %d endpoints in each list", ErrInvalid, i.ID, maxEndpoints)
		}
		for _, endpoint := range endpoints {
			if err := endpoint.validate(); err != nil {
				return fmt.Errorf("%w: intent %q: %v", ErrInvalid, i.ID, err)
			}
		}
	}
	// Use the catalog's exact version, platform and archive filename grammar.
	placeholder := func(name string) *catalog.Artifact {
		return &catalog.Artifact{Filename: name, SHA256: strings.Repeat("0", 64), Size: 1}
	}
	manifest := catalog.Manifest{
		Address: i.Address(), Version: i.Version, Protocols: []string{"0.0"},
		Key:       &catalog.SigningKey{ID: "-", Fingerprint: "-"},
		Checksums: placeholder(i.sumsName()), Signature: placeholder(i.sumsName() + ".sig"),
	}
	for _, target := range i.Platforms {
		manifest.Platforms = append(manifest.Platforms, catalog.Platform{
			OS: target.OS, Arch: target.Arch, Archive: *placeholder(i.archiveName(target)),
		})
	}
	if err := manifest.Validate(); err != nil {
		return fmt.Errorf("%w: intent %q: %v", ErrInvalid, i.ID, err)
	}
	return nil
}

func (i Intent) archiveName(target Target) string {
	return "terraform-provider-" + i.Name + "_" + i.Version + "_" + target.String() + ".zip"
}

func (i Intent) sumsName() string {
	return "terraform-provider-" + i.Name + "_" + i.Version + "_SHA256SUMS"
}

func (e Endpoint) validate() error {
	u, err := url.Parse(e.Origin)
	if err != nil || u == nil || u.Scheme != "https" || e.Origin != "https://"+u.Host || !validHost(u.Host) {
		return errors.New("endpoint origin must be a canonical HTTPS DNS authority without a port")
	}
	if e.PathPrefix == "/" || !strings.HasSuffix(e.PathPrefix, "/") || !validPath(e.PathPrefix) {
		return errors.New("endpoint path prefix must be a canonical directory below root")
	}
	return nil
}

func validHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	a := catalog.Address{Kind: catalog.Mirror, Origin: host, Namespace: "x", Name: "x"}
	return a.Validate() == nil
}

func validPath(p string) bool {
	clean := path.Clean(p)
	return len(p) <= 4096 && pathCharacters.MatchString(p) && (p == clean || clean != "/" && p == clean+"/")
}
