package catalog

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

type EvidencePolicy struct {
	Profile       string `json:"profile"`
	Workflow      string `json:"workflow"`
	PublicKey     string `json:"ed25519_public_key"`
	Fixture       string `json:"fixture_sha256"`
	Lock          string `json:"lock_sha256"`
	Prior         string `json:"prior_sha256,omitempty"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version"`
	Target        string `json:"target"`
	Test          string `json:"test_kind"`
	MaxAgeSeconds int64  `json:"max_age_seconds"`
}

func (p EvidencePolicy) validate() error {
	key, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || !part.MatchString(p.Profile) ||
		p.Workflow == "" || len(p.Workflow) > 160 || !hexDigest.MatchString(p.Fixture) ||
		!hexDigest.MatchString(p.Lock) || p.Prior != "" && !hexDigest.MatchString(p.Prior) ||
		p.Engine != "terraform" && p.Engine != "opentofu" || p.EngineVersion == "" || len(p.EngineVersion) > 64 ||
		!part.MatchString(p.Target) || p.MaxAgeSeconds <= 0 || p.MaxAgeSeconds > int64((30*24*time.Hour)/time.Second) {
		return errors.New("invalid signed compatibility policy")
	}
	switch p.Test {
	case "validate", "mock":
		return nil
	case "stateful", "plan":
		if p.Prior != "" {
			return nil
		}
	}
	return errors.New("unsupported test kind or missing baseline in signed compatibility policy")
}

// EvidenceStatement binds the report to the coordinate, digests and workflow.
// The transport proves the workflow identity and supplies the actor label.
func EvidenceStatement(e Evidence) ([]byte, error) {
	e.Actor = ""
	e.Signature = ""
	e.ObservedAt, e.ExpiresAt = e.ObservedAt.UTC(), e.ExpiresAt.UTC()
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return append([]byte("infracairn:compatibility-evidence:v1\n"), payload...), nil
}

func (p EvidencePolicy) accepts(e Evidence, release Release, now time.Time) bool {
	if e.Profile != p.Profile || e.Workflow != p.Workflow || e.ReleaseID != release.ID ||
		e.ObservedDigest != release.EvidenceDigest() || e.Candidate != release.EvidenceDigest() ||
		e.Test != p.Test || e.Fixture != p.Fixture || e.Lock != p.Lock || e.Prior != p.Prior ||
		e.Engine != p.Engine || e.EngineVersion != p.EngineVersion || e.Target != p.Target ||
		now.Sub(e.ObservedAt) > time.Duration(p.MaxAgeSeconds)*time.Second ||
		e.ObservedAt.After(now) || !e.ExpiresAt.After(now) {
		return false
	}
	key, err := base64.RawURLEncoding.DecodeString(p.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(e.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	statement, err := EvidenceStatement(e)
	return err == nil && ed25519.Verify(ed25519.PublicKey(key), statement, signature)
}
