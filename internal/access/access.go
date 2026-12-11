package access

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Role string

const (
	Admin              Role = "admin"
	NamespaceAdmin     Role = "namespace_admin"
	Reader             Role = "reader"
	Publisher          Role = "publisher"
	Approver           Role = "approver"
	Evidence           Role = "evidence"
	DeploymentReporter Role = "deployment_reporter"
)

type Grant struct {
	ID         string    `json:"id"`
	Actor      string    `json:"actor"`
	TokenHash  string    `json:"token_sha256"`
	Roles      []Role    `json:"roles"`
	Namespaces []string  `json:"namespaces,omitempty"`
	Preview    []string  `json:"preview,omitempty"`
	Profiles   []string  `json:"profiles,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
}

type Principal struct {
	ID         string
	Actor      string
	Roles      []Role
	Namespaces []string
	Preview    []string
	Profiles   []string
	ExpiresAt  time.Time
}

func (p Principal) Can(role Role, namespace string) bool {
	for _, assigned := range p.Roles {
		if assigned == Admin {
			return true
		}
		if (assigned == role || role == Reader && (assigned == Publisher || assigned == Approver)) &&
			has(p.Namespaces, namespace) {
			return true
		}
	}
	return false
}

func (p Principal) CanPreview(namespace, id string) bool {
	return p.Can(Evidence, namespace) && has(p.Preview, id)
}

func (p Principal) CanRecord(namespace, id, profile string) bool {
	return p.CanPreview(namespace, id) && has(p.Profiles, profile)
}

func (p Principal) BrowseNamespaces() []string {
	var namespaces []string
	for _, namespace := range p.Namespaces {
		if p.Can(Reader, namespace) {
			namespaces = append(namespaces, namespace)
		}
	}
	return namespaces
}

func has[T comparable](list []T, target T) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

type Directory struct {
	byToken map[[32]byte]Principal
	byID    map[string]Principal
	now     func() time.Time
}

func NewDirectory(grants []Grant) (*Directory, error) {
	d := &Directory{byToken: map[[32]byte]Principal{}, byID: map[string]Principal{}, now: time.Now}
	for _, g := range grants {
		decoded, err := hex.DecodeString(g.TokenHash)
		if err != nil || len(decoded) != 32 || g.ID == "" || strings.HasPrefix(g.ID, "oidc:") || len(g.ID) > 160 || g.Actor == "" ||
			len(g.Actor) > 256 || strings.ContainsAny(g.Actor, "\r\n") || len(g.Roles) == 0 {
			return nil, errors.New("invalid registry credential definition")
		}
		digest := [32]byte(decoded)
		if _, ok := d.byToken[digest]; ok {
			return nil, errors.New("multiple registry credentials use the same token")
		}
		if _, ok := d.byID[g.ID]; ok {
			return nil, errors.New("duplicate registry credential identity")
		}
		for _, role := range g.Roles {
			switch role {
			case Admin, NamespaceAdmin, Reader, Publisher, Approver, Evidence, DeploymentReporter:
			default:
				return nil, errors.New("invalid registry credential role")
			}
		}
		if len(g.Namespaces) == 0 && !has(g.Roles, Admin) {
			return nil, errors.New("non-admin credential requires a namespace")
		}
		p := Principal{ID: g.ID, Actor: g.Actor, Roles: g.Roles, Namespaces: g.Namespaces,
			Preview: g.Preview, Profiles: g.Profiles, ExpiresAt: g.ExpiresAt}
		d.byToken[digest], d.byID[g.ID] = p, p
	}
	return d, nil
}

func (d *Directory) Resolve(token string) (Principal, bool) {
	if len(token) < 32 || len(token) > 512 {
		return Principal{}, false
	}
	p, ok := d.byToken[sha256.Sum256([]byte(token))]
	if !ok || !d.valid(p) {
		return Principal{}, false
	}
	return p, true
}

func (d *Directory) ResolveID(id string) (Principal, bool) {
	p, ok := d.byID[id]
	if !ok || !d.valid(p) {
		return Principal{}, false
	}
	return p, true
}

func (d *Directory) valid(p Principal) bool {
	return p.ExpiresAt.IsZero() || p.ExpiresAt.After(d.now())
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type Seal struct {
	key []byte
}

func NewSeal(key []byte) (*Seal, error) {
	if len(key) < 32 {
		return nil, errors.New("capability signing key must contain at least 32 bytes")
	}
	return &Seal{key: append([]byte(nil), key...)}, nil
}

func (s *Seal) Encode(purpose string, v any) (string, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(body)
	return encoded + "." + base64.RawURLEncoding.EncodeToString(s.mac(purpose, encoded)), nil
}

func (s *Seal) Decode(purpose, token string, v any) bool {
	if len(token) > 4096 {
		return false
	}
	body, signature, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	provided, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || !hmac.Equal(s.mac(purpose, body), provided) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(body)
	return err == nil && json.Unmarshal(decoded, v) == nil
}

func (s *Seal) mac(purpose, body string) []byte {
	h := hmac.New(sha256.New, s.key)
	_, _ = h.Write([]byte(purpose + "\x00" + body))
	return h.Sum(nil)
}
