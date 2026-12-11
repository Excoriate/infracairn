package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Bound the lifetime of a removed signing key even when no new kid has been
// presented. The maintained keyset still handles in-window rotations and
// coalesces simultaneous refresh requests for an unknown kid.
const keyCacheLifetime = 5 * time.Minute

type refreshingKeys struct {
	client   *http.Client
	url      string
	now      func() time.Time
	mu       sync.Mutex
	remote   *oidc.RemoteKeySet
	deadline time.Time
}

func (k *refreshingKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	k.mu.Lock()
	now := k.now()
	if k.remote == nil || !k.deadline.After(now) {
		k.remote = oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), k.client), k.url)
		k.deadline = now.Add(keyCacheLifetime)
	}
	set := k.remote
	k.mu.Unlock()
	return set.VerifySignature(ctx, token)
}

type signingKeyTransport struct {
	base      http.RoundTripper
	algorithm string
}

func (t signingKeyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp, nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || len(data) > 1<<20 {
		return nil, ErrUnavailable
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil || len(set.Keys) > 128 {
		return nil, ErrUnavailable
	}
	valid := []json.RawMessage{}
	kids := map[string]bool{}
	for _, raw := range set.Keys {
		id, ok := allowsVerification(raw, t.algorithm)
		if !ok {
			continue
		}
		if kids[id] {
			return nil, ErrUnavailable
		}
		kids[id] = true
		valid = append(valid, raw)
	}
	set.Keys = valid
	filtered, err := json.Marshal(set)
	if err != nil {
		return nil, ErrUnavailable
	}
	resp.Body = io.NopCloser(bytes.NewReader(filtered))
	resp.ContentLength = int64(len(filtered))
	return resp, nil
}

func allowsVerification(raw json.RawMessage, alg string) (string, bool) {
	fields, ok := object(string(raw))
	if !ok {
		return "", false
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, exists := fields[name]; exists {
			return "", false // The provider must publish public material only.
		}
	}
	kid, ok := getString(fields, "kid")
	if !ok || !opaqueText(kid, 256) {
		return "", false
	}
	if use, exists := fields["use"]; exists && use != "sig" {
		return "", false
	}
	if keyAlg, exists := fields["alg"]; exists && keyAlg != alg {
		return "", false
	}
	if ops, exists := fields["key_ops"]; exists {
		values, ok := ops.([]any)
		if !ok || !slices.Contains(values, any("verify")) {
			return "", false
		}
	}
	switch kind, _ := getString(fields, "kty"); {
	case kind == "RSA" && (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")):
		modulus, _ := getString(fields, "n")
		n, err := base64.RawURLEncoding.DecodeString(modulus)
		if err != nil || len(n) > 1024 || new(big.Int).SetBytes(n).BitLen() < 2048 {
			return "", false
		}
		return kid, true
	case kind == "EC" && strings.HasPrefix(alg, "ES"):
		curve, _ := getString(fields, "crv")
		return kid, map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg] == curve
	case kind == "OKP" && alg == "EdDSA":
		curve, _ := getString(fields, "crv")
		return kid, curve == "Ed25519"
	default:
		return "", false
	}
}
