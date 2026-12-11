// Package auditcopy preserves a complete, explicitly scoped catalog audit
// snapshot as a signed stream for offline use.
package auditcopy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaVersion = 1
	MaxNamespaces = 256
	MaxEvents     = 1_000_000
	MaxEventBytes = 16 << 10
	MaxBodyBytes  = 1 << 30
	maxHeader     = 64 << 10

	signatureDomain  = "infracairn-audit-backup-v1\x00"
	checkpointDomain = "infracairn-audit-checkpoint-v1\x00"
)

var (
	ErrFormat   = errors.New("invalid audit archive format")
	ErrTrust    = errors.New("audit archive signer or scope is not trusted")
	ErrMarker   = errors.New("audit archive does not match the independently trusted checkpoint")
	ErrDigest   = errors.New("audit archive event digest does not match")
	ErrConflict = errors.New("destination conflicts with the verified audit archive")

	idPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	namespacePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,62}[a-zA-Z0-9])?$`)
	actionPattern    = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,127}$`)
	digestPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Event uses the catalog's canonical JSON representation. Namespace is an
// empty string only for system events. Time is the original UTC timestamp.
type Event struct {
	ID        string    `json:"id"`
	Namespace string    `json:"namespace"`
	ReleaseID string    `json:"release_id,omitempty"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Reason    string    `json:"reason,omitempty"`
	Time      time.Time `json:"time"`
}

type Selection struct {
	Registry   string    `json:"registry"`
	Namespaces []string  `json:"namespaces"`
	Cutoff     time.Time `json:"cutoff"`
}

// Source supplies a single consistent catalog snapshot sorted by namespace,
// event time and event ID, all in ascending order. It must propagate visitor
// errors and report any failure reading the snapshot.
type Source func(context.Context, func(Event) error) error

type Signer struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
}

// Trust contains an independent key, exact scope and checkpoint pin. The pin
// must come from the trusted source, separate from the archive itself.
type Trust struct {
	Registry         string                       `json:"registry"`
	Namespaces       []string                     `json:"namespaces"`
	CheckpointSHA256 string                       `json:"checkpoint_sha256"`
	Keys             map[string]ed25519.PublicKey `json:"keys"`
}

type Manifest struct {
	Schema       int       `json:"schema"`
	Registry     string    `json:"registry"`
	Namespaces   []string  `json:"namespaces"`
	Cutoff       time.Time `json:"cutoff"`
	Count        int       `json:"count"`
	EventsSHA256 string    `json:"events_sha256"`
	SignerKeyID  string    `json:"signer_key_id"`
}

// CheckpointSHA256 binds the registry, exact scopes, cutoff, event count and
// stream digest independently of the current signing key.
func (m Manifest) CheckpointSHA256() string {
	body, err := json.Marshal(struct {
		Schema       int       `json:"schema"`
		Registry     string    `json:"registry"`
		Namespaces   []string  `json:"namespaces"`
		Cutoff       time.Time `json:"cutoff"`
		Count        int       `json:"count"`
		EventsSHA256 string    `json:"events_sha256"`
	}{m.Schema, m.Registry, m.Namespaces, m.Cutoff, m.Count, m.EventsSHA256})
	if err != nil {
		return ""
	}
	hash := sha256.New()
	hash.Write([]byte(checkpointDomain))
	hash.Write(body)
	return hex.EncodeToString(hash.Sum(nil))
}

func normalizedNamespaces(names []string) ([]string, error) {
	if len(names) == 0 || len(names) > MaxNamespaces {
		return nil, fmt.Errorf("%w: select one through %d exact scopes", ErrFormat, MaxNamespaces)
	}
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	for i, scope := range sorted {
		if (scope != "" && !namespacePattern.MatchString(scope)) || (i > 0 && sorted[i-1] == scope) {
			return nil, fmt.Errorf("%w: invalid or repeated namespace selection", ErrFormat)
		}
	}
	return sorted, nil
}

func validTime(t time.Time) bool {
	return !t.IsZero() && t.Year() >= 1 && t.Year() <= 9999 && t.Nanosecond()%int(time.Millisecond) == 0
}

func (m Manifest) validate() error {
	names, err := normalizedNamespaces(m.Namespaces)
	if err != nil || !slices.Equal(names, m.Namespaces) || m.Schema != SchemaVersion || !idPattern.MatchString(m.Registry) ||
		!idPattern.MatchString(m.SignerKeyID) || !validTime(m.Cutoff) || m.Count < 0 || m.Count > MaxEvents || !digestPattern.MatchString(m.EventsSHA256) {
		return fmt.Errorf("%w: invalid archive manifest", ErrFormat)
	}
	return nil
}

func (e Event) validate() error {
	if !idPattern.MatchString(e.ID) || (e.ReleaseID != "" && !digestPattern.MatchString(e.ReleaseID)) ||
		!actionPattern.MatchString(e.Action) || !validTime(e.Time) || strings.TrimSpace(e.Actor) == "" ||
		len(e.Actor) > 256 || strings.ContainsAny(e.Actor, "\r\n") || !utf8.ValidString(e.Actor) ||
		len(e.Reason) > 4096 || !utf8.ValidString(e.Reason) {
		return fmt.Errorf("%w: invalid audit event", ErrFormat)
	}
	return nil
}
