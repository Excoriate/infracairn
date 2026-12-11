// Package adoption authenticates opted-in deployment summaries for exact
// published artifacts. A verified summary records a workflow's report.
package adoption

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	SchemaVersion       = 1
	MaxReportBytes      = 16 << 10
	MaxAgeSeconds       = 7 * 24 * 60 * 60
	MaxRetentionSeconds = 90 * 24 * 60 * 60

	statementDomain = "infracairn:deployment-observation:v1\n"
	replayDomain    = "infracairn:deployment-observation-run:v1\n"
)

var (
	ErrFormat    = errors.New("invalid deployment observation")
	ErrTrust     = errors.New("workflow credential or signing key is not enrolled for this deployment scope")
	ErrBinding   = errors.New("observation does not identify the exact published artifact or baseline")
	ErrFreshness = errors.New("deployment observation is outside the configured intake window")
	ErrSignature = errors.New("invalid deployment observation signature")

	digestPattern    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	namespacePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,62}[a-zA-Z0-9])?$`)
	profilePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	targetPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}_[a-z0-9][a-z0-9-]{0,31}$`)
	workflowPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	principalPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	versionPattern   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`)
)

type Artifact struct {
	ReleaseID      string `json:"release_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ArchiveSHA256  string `json:"archive_sha256"`
}

type Report struct {
	SchemaVersion     int       `json:"schema_version"`
	Origin            string    `json:"origin"`
	Namespace         string    `json:"namespace"`
	Workflow          string    `json:"workflow"`
	Profile           string    `json:"profile"`
	Target            string    `json:"target"`
	Engine            string    `json:"engine"`
	EngineVersion     string    `json:"engine_version"`
	WorkflowRunSHA256 string    `json:"workflow_run_sha256"`
	Release           Artifact  `json:"release"`
	Prior             *Artifact `json:"prior,omitempty"`
	LockSHA256        string    `json:"lock_sha256"`
	ObservedAt        time.Time `json:"observed_at"`
	Result            string    `json:"result"`
	Signature         string    `json:"signature,omitempty"`
}

// Policy enrolls one authenticated workflow principal for one reporting scope.
// The operator provisions this independently of the caller and report.
type Policy struct {
	Origin           string `json:"origin"`
	Namespace        string `json:"namespace"`
	PrincipalID      string `json:"principal_id"`
	Workflow         string `json:"workflow"`
	Profile          string `json:"profile"`
	Target           string `json:"target"`
	PublicKey        string `json:"ed25519_public_key"`
	MaxAgeSeconds    int64  `json:"max_age_seconds"`
	RetentionSeconds int64  `json:"retention_seconds"`
}

// PublishedRelease is the authoritative catalog view. Coordinate identifies
// the package without a version. The current release must be active. A prior
// may be withdrawn if the catalog still proves its publication and digests.
type PublishedRelease struct {
	Artifact
	Namespace   string
	Coordinate  string
	PublishedAt time.Time
	Active      bool
}

type Verified struct {
	Report          Report    `json:"report"`
	AcceptedAt      time.Time `json:"accepted_at"`
	RetainUntil     time.Time `json:"retain_until"`
	StatementSHA256 string    `json:"statement_sha256"`
	SignerSHA256    string    `json:"signer_sha256"`
	ReplayKey       string    `json:"-"`
}

func (a Artifact) valid() bool {
	return digestPattern.MatchString(a.ReleaseID) && digestPattern.MatchString(a.ManifestSHA256) &&
		digestPattern.MatchString(a.ArchiveSHA256)
}

func (r Report) validate() error {
	if r.SchemaVersion != SchemaVersion || !validScope(r.Origin, r.Namespace, r.Workflow, r.Profile, r.Target) ||
		(r.Engine != "terraform" && r.Engine != "opentofu") || len(r.EngineVersion) > 64 ||
		!versionPattern.MatchString(r.EngineVersion) || !digestPattern.MatchString(r.WorkflowRunSHA256) ||
		!digestPattern.MatchString(r.LockSHA256) || !r.Release.valid() ||
		(r.Prior != nil && (!r.Prior.valid() || r.Prior.ReleaseID == r.Release.ReleaseID)) ||
		r.ObservedAt.IsZero() || r.ObservedAt.UTC().Year() < 1 || r.ObservedAt.UTC().Year() > 9999 {
		return ErrFormat
	}
	switch r.Result {
	case "deployed", "failed", "unknown":
		return nil
	default:
		return ErrFormat
	}
}

// Validate checks a policy during configuration. It does not enroll a
// principal or resolve its current bearer credential.
func (p Policy) Validate() error {
	_, err := p.key()
	return err
}

func (p Policy) key() (ed25519.PublicKey, error) {
	key, err := canonicalBase64(p.PublicKey, ed25519.PublicKeySize)
	if err != nil || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) ||
		!validScope(p.Origin, p.Namespace, p.Workflow, p.Profile, p.Target) || !principalPattern.MatchString(p.PrincipalID) ||
		p.MaxAgeSeconds <= 0 || p.MaxAgeSeconds > MaxAgeSeconds ||
		p.RetentionSeconds < p.MaxAgeSeconds || p.RetentionSeconds > MaxRetentionSeconds {
		return nil, ErrTrust
	}
	return ed25519.PublicKey(key), nil
}

func validScope(origin, namespace, workflow, profile, target string) bool {
	return validOrigin(origin) && namespacePattern.MatchString(namespace) && workflowPattern.MatchString(workflow) &&
		profilePattern.MatchString(profile) && targetPattern.MatchString(target)
}

func validOrigin(raw string) bool {
	if len(raw) > 300 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Host != strings.ToLower(u.Host) || u.Opaque != "" || u.User != nil ||
		u.Path != "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.String() != raw || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number <= 0 || number > 65535 || strconv.Itoa(number) != port {
			return false
		}
	}
	return u.Scheme == "https" || u.Scheme == "http" &&
		(u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())
}

func canonicalBase64(value string, length int) ([]byte, error) {
	encoding := base64.RawURLEncoding.Strict()
	if len(value) != encoding.EncodedLen(length) {
		return nil, ErrFormat
	}
	data, err := encoding.DecodeString(value)
	if err != nil || len(data) != length || encoding.EncodeToString(data) != value {
		return nil, ErrFormat
	}
	return data, nil
}

func (r Report) normalized() Report {
	r.ObservedAt = r.ObservedAt.UTC()
	if r.Prior != nil {
		prior := *r.Prior
		r.Prior = &prior
	}
	return r
}

// Statement returns the versioned signing input. PrincipalID must come from
// the expected enrollment and must match the authenticated caller at intake.
func Statement(report Report, principalID string) ([]byte, error) {
	if err := report.validate(); err != nil {
		return nil, err
	}
	if !principalPattern.MatchString(principalID) {
		return nil, ErrTrust
	}
	report = report.normalized()
	report.Signature = ""
	return domainJSON(statementDomain, struct {
		PrincipalID string `json:"principal_id"`
		Report
	}{principalID, report})
}

func Sign(report Report, principalID string, privateKey ed25519.PrivateKey) (Report, error) {
	if len(privateKey) != ed25519.PrivateKeySize || !bytes.Equal(privateKey, ed25519.NewKeyFromSeed(privateKey.Seed())) {
		return Report{}, ErrTrust
	}
	report = report.normalized()
	statement, err := Statement(report, principalID)
	if err != nil {
		return Report{}, err
	}
	report.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, statement))
	return report, nil
}

// Verify authenticates a report using current catalog, principal and policy
// values. The caller implements private access, exact retry and storage expiry.
func Verify(report Report, policy Policy, principalID string, current PublishedRelease, prior *PublishedRelease, now time.Time) (Verified, error) {
	report = report.normalized()
	if err := report.validate(); err != nil {
		return Verified{}, err
	}
	key, err := policy.key()
	if err != nil || principalID != policy.PrincipalID ||
		report.Origin != policy.Origin || report.Namespace != policy.Namespace || report.Workflow != policy.Workflow ||
		report.Profile != policy.Profile || report.Target != policy.Target {
		return Verified{}, ErrTrust
	}
	if now.IsZero() || report.ObservedAt.After(now) ||
		!now.Before(report.ObservedAt.Add(time.Duration(policy.MaxAgeSeconds)*time.Second)) {
		return Verified{}, ErrFreshness
	}
	if !matchesPublished(report, report.Release, current) || !current.Active || current.Coordinate == "" {
		return Verified{}, ErrBinding
	}
	if (report.Prior == nil) != (prior == nil) ||
		prior != nil && (!matchesPublished(report, *report.Prior, *prior) || prior.Coordinate != current.Coordinate) {
		return Verified{}, ErrBinding
	}
	signature, err := canonicalBase64(report.Signature, ed25519.SignatureSize)
	if err != nil {
		return Verified{}, ErrSignature
	}
	statement, err := Statement(report, principalID)
	if err != nil || !ed25519.Verify(key, statement, signature) {
		return Verified{}, ErrSignature
	}
	replay, err := domainJSON(replayDomain, []string{
		report.Origin, report.Namespace, principalID, report.Workflow,
		report.Profile, report.Target, current.Coordinate, report.WorkflowRunSHA256,
	})
	if err != nil {
		return Verified{}, err
	}
	return Verified{
		Report: report, AcceptedAt: now.UTC(), RetainUntil: report.ObservedAt.Add(time.Duration(policy.RetentionSeconds) * time.Second),
		StatementSHA256: sha256Hex(statement), SignerSHA256: sha256Hex(key), ReplayKey: sha256Hex(replay),
	}, nil
}

func matchesPublished(report Report, supplied Artifact, catalog PublishedRelease) bool {
	return supplied == catalog.Artifact && report.Namespace == catalog.Namespace && !catalog.PublishedAt.IsZero() &&
		!catalog.PublishedAt.After(report.ObservedAt)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func domainJSON(domain string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return append([]byte(domain), raw...), nil
}
