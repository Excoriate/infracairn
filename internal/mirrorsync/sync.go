package mirrorsync

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/ingest"
	"github.com/ProtonMail/go-crypto/openpgp"
)

const (
	discoveryPath      = "/.well-known/terraform.json"
	maxDiscoveryBytes  = 64 << 10
	maxMetadataBytes   = 4 << 20
	maxChecksumsBytes  = 1 << 20
	maxSignatureBytes  = 64 << 10
	maxArchiveBytes    = 1 << 30
	maxOperationBytes  = 2 << 30
	maxSigningKeyBytes = 512 << 10
	maxSyncDuration    = 5 * time.Minute
)

type Result struct {
	Release catalog.Release `json:"release"`
	Created bool            `json:"created"`
}

// Sync retrieves and verifies the exact import described by an operator intent.
// The caller authenticates and authorizes actor. Sync always uses catalog staging.
func (s *Service) Sync(ctx context.Context, intentID, actor string) (Result, error) {
	intent, ok := s.intents[intentID]
	if !ok {
		return Result{}, ErrUnknownIntent
	}
	if intent.Suppressed {
		return Result{}, ErrSuppressed
	}
	if err := catalog.ValidateActor(actor); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	ctx, cancel := context.WithTimeout(ctx, maxSyncDuration)
	defer cancel()
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return Result{}, transportError(ctx, "mirror sync")
	}
	if _, err := s.db.GetNamespace(ctx, intent.Namespace); err != nil {
		return Result{}, err
	}
	plan, err := s.readMetadata(ctx, intent)
	if err != nil {
		return Result{}, err
	}
	directory, err := os.MkdirTemp("", "infracairn-mirror-")
	if err != nil {
		return Result{}, fmt.Errorf("create mirror staging: %w", err)
	}
	defer os.RemoveAll(directory)
	manifest, files, err := s.download(ctx, plan, directory)
	if err != nil {
		return Result{}, err
	}
	verified, err := ingest.PrepareTrusted(ctx, manifest, files, s.blobs, intent.SignerFingerprints)
	if err != nil {
		if errors.Is(err, ingest.ErrInvalid) || errors.Is(err, ingest.ErrTrust) {
			return Result{}, fmt.Errorf("%w: %v", ErrUnverified, err)
		}
		return Result{}, err
	}
	release, created, err := s.db.Stage(ctx, verified, actor)
	if err != nil {
		return Result{}, err
	}
	return Result{Release: release, Created: created}, nil
}

type discoveryDocument struct {
	Providers string `json:"providers.v1"`
}

type versionDocument struct {
	Versions []struct {
		Version   string   `json:"version"`
		Protocols []string `json:"protocols"`
		Platforms []Target `json:"platforms"`
	} `json:"versions"`
}

type packageDocument struct {
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Filename     string   `json:"filename"`
	Protocols    []string `json:"protocols"`
	ArchiveURL   string   `json:"download_url"`
	ChecksumURL  string   `json:"shasums_url"`
	SignatureURL string   `json:"shasums_signature_url"`
	Digest       string   `json:"shasum"`
	SigningKeys  struct {
		Public []upstreamKey `json:"gpg_public_keys"`
	} `json:"signing_keys"`
}

type upstreamKey struct {
	ID    string `json:"key_id"`
	Armor string `json:"ascii_armor"`
}

type packagePlan struct {
	Target
	url      *url.URL
	filename string
	digest   string
}

type releasePlan struct {
	intent    Intent
	protocols []string
	checksums *url.URL
	signature *url.URL
	packages  []packagePlan
	keys      [][]upstreamKey
}

func route(base *url.URL, components ...string) *url.URL {
	u := *base
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + strings.Join(components, "/")
	return &u
}

func (s *Service) readMetadata(ctx context.Context, intent Intent) (releasePlan, error) {
	registry := allowedEndpoints(intent.RegistryEndpoints)
	artifacts := allowedEndpoints(intent.ArtifactEndpoints)
	discovery := &url.URL{Scheme: "https", Host: intent.Origin, Path: discoveryPath}
	var document discoveryDocument
	discoveryBase, err := s.transport.readJSON(ctx, discovery, func(u *url.URL) bool {
		return *u == *discovery || registry(u)
	}, maxDiscoveryBytes, "service discovery", &document)
	if err != nil {
		return releasePlan{}, err
	}
	api, err := resolveURL(discoveryBase, document.Providers, registry)
	if err != nil {
		return releasePlan{}, err
	}
	if api.RawQuery != "" {
		return releasePlan{}, fmt.Errorf("%w: provider discovery base contains query parameters", ErrUnverified)
	}
	var releases versionDocument
	_, err = s.transport.readJSON(ctx, route(api, intent.Namespace, intent.Name, "versions"), registry,
		maxMetadataBytes, "provider version index", &releases)
	if err != nil {
		return releasePlan{}, err
	}
	if releases.Versions == nil {
		return releasePlan{}, fmt.Errorf("%w: provider index omitted versions", ErrUnverified)
	}
	plan := releasePlan{intent: intent}
	found := false
	for _, entry := range releases.Versions {
		if entry.Version != intent.Version {
			continue
		}
		if found {
			return releasePlan{}, fmt.Errorf("%w: duplicate exact version in upstream index", ErrUnverified)
		}
		found = true
		plan.protocols = slices.Clone(entry.Protocols)
		slices.Sort(plan.protocols)
		for _, target := range intent.Platforms {
			if len(entry.Platforms) != 0 && !slices.Contains(entry.Platforms, target) {
				return releasePlan{}, fmt.Errorf("%w: exact version does not list %s", ErrUpstreamNotFound, target)
			}
		}
	}
	if !found {
		return releasePlan{}, ErrUpstreamNotFound
	}
	for _, target := range intent.Platforms {
		var metadata packageDocument
		download := route(api, intent.Namespace, intent.Name, intent.Version, "download", target.OS, target.Arch)
		finalURL, err := s.transport.readJSON(ctx, download, registry, maxMetadataBytes, "provider package metadata", &metadata)
		if err != nil {
			return releasePlan{}, err
		}
		slices.Sort(metadata.Protocols)
		if len(plan.protocols) == 0 {
			plan.protocols = slices.Clone(metadata.Protocols)
		}
		digest := strings.ToLower(metadata.Digest)
		archive := catalog.Artifact{Filename: metadata.Filename, SHA256: digest, Size: 1}
		if metadata.OS != target.OS || metadata.Arch != target.Arch || metadata.Filename != intent.archiveName(target) ||
			archive.Validate() != nil || len(metadata.Protocols) == 0 || !slices.Equal(metadata.Protocols, plan.protocols) ||
			len(metadata.SigningKeys.Public) == 0 || len(metadata.SigningKeys.Public) > maxFingerprints {
			return releasePlan{}, fmt.Errorf("%w: inconsistent provider metadata for %s", ErrUnverified, target)
		}
		archiveURL, err := resolveURL(finalURL, metadata.ArchiveURL, artifacts)
		if err != nil {
			return releasePlan{}, err
		}
		checksums, err := resolveURL(finalURL, metadata.ChecksumURL, artifacts)
		if err != nil {
			return releasePlan{}, err
		}
		signature, err := resolveURL(finalURL, metadata.SignatureURL, artifacts)
		if err != nil {
			return releasePlan{}, err
		}
		if plan.checksums == nil {
			plan.checksums, plan.signature = checksums, signature
		}
		if *plan.checksums != *checksums || *plan.signature != *signature {
			return releasePlan{}, fmt.Errorf("%w: platforms disagree on release-wide signature resources", ErrUnverified)
		}
		plan.packages = append(plan.packages, packagePlan{Target: target, url: archiveURL, filename: metadata.Filename, digest: digest})
		plan.keys = append(plan.keys, metadata.SigningKeys.Public)
	}
	return plan, nil
}

func (s *Service) download(ctx context.Context, plan releasePlan, directory string) (catalog.Manifest, map[string]ingest.Input, error) {
	intent := plan.intent
	allowed := allowedEndpoints(intent.ArtifactEndpoints)
	manifest := catalog.Manifest{Address: intent.Address(), Version: intent.Version, Protocols: plan.protocols}
	files := make(map[string]ingest.Input, len(plan.packages)+2)
	var err error
	manifest.Checksums, err = s.save(ctx, directory, intent.sumsName(), plan.checksums, allowed, maxChecksumsBytes, files)
	if err != nil {
		return catalog.Manifest{}, nil, err
	}
	manifest.Signature, err = s.save(ctx, directory, intent.sumsName()+".sig", plan.signature, allowed, maxSignatureBytes, files)
	if err != nil {
		return catalog.Manifest{}, nil, err
	}
	sums, err := os.ReadFile(files[manifest.Checksums.Filename].Path)
	if err != nil {
		return catalog.Manifest{}, nil, err
	}
	sig, err := os.ReadFile(files[manifest.Signature.Filename].Path)
	if err != nil {
		return catalog.Manifest{}, nil, err
	}
	armor, err := authorizedArmor(plan, sums, sig)
	if err != nil {
		return catalog.Manifest{}, nil, err
	}
	manifest.Key = &catalog.SigningKey{Armor: armor}
	budget := int64(maxOperationBytes) - manifest.Checksums.Size - manifest.Signature.Size
	for _, pkg := range plan.packages {
		if budget <= 0 {
			return catalog.Manifest{}, nil, fmt.Errorf("%w: release exceeds the mirror download budget", ErrUnverified)
		}
		archive, err := s.save(ctx, directory, pkg.filename, pkg.url, allowed, min(budget, maxArchiveBytes), files)
		if err != nil {
			return catalog.Manifest{}, nil, err
		}
		if archive.SHA256 != pkg.digest {
			return catalog.Manifest{}, nil, fmt.Errorf("%w: archive digest differs from metadata for %s", ErrUnverified, pkg.Target)
		}
		budget -= archive.Size
		manifest.Platforms = append(manifest.Platforms, catalog.Platform{OS: pkg.OS, Arch: pkg.Arch, Archive: *archive})
	}
	return manifest, files, nil
}

func (s *Service) save(ctx context.Context, directory, filename string, location *url.URL, allowed allowedURL, limit int64, files map[string]ingest.Input) (*catalog.Artifact, error) {
	response, err := s.transport.get(ctx, location, allowed, limit, "release artifact")
	if err != nil {
		return nil, err
	}
	defer response.Close()
	file, err := os.CreateTemp(directory, "artifact-")
	if err != nil {
		return nil, err
	}
	digest := sha256.New()
	n, err := io.CopyN(io.MultiWriter(file, digest), response, limit+1)
	closeErr := file.Close()
	if err != nil && err != io.EOF {
		if pathErr := (*os.PathError)(nil); errors.As(err, &pathErr) {
			return nil, err
		}
		return nil, transportError(ctx, "release artifact")
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if n <= 0 || n > limit || response.Size >= 0 && response.Size != n {
		return nil, fmt.Errorf("%w: empty, incomplete or oversized release artifact", ErrUnverified)
	}
	artifact := catalog.Artifact{Filename: filename, Size: n, SHA256: hex.EncodeToString(digest.Sum(nil))}
	files[filename] = ingest.Input{Path: file.Name(), Size: n}
	return &artifact, nil
}

// Select a key from the registry response by a full fingerprint and proof of
// possession. Ingest independently checks the selected key, signed filename
// digest and archive before any blob becomes a catalog candidate.
func authorizedArmor(plan releasePlan, sums, signature []byte) (string, error) {
	for _, key := range plan.keys[0] {
		if len(key.Armor) > maxSigningKeyBytes {
			continue
		}
		ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(key.Armor))
		if err != nil || len(ring) != 1 || ring[0].PrimaryKey == nil {
			continue
		}
		fingerprint := strings.ToUpper(hex.EncodeToString(ring[0].PrimaryKey.Fingerprint))
		if !slices.Contains(plan.intent.SignerFingerprints, fingerprint) ||
			!strings.EqualFold(key.ID, fmt.Sprintf("%016X", ring[0].PrimaryKey.KeyId)) {
			continue
		}
		armor := strings.TrimSpace(key.Armor)
		agreed := true
		for _, reported := range plan.keys[1:] {
			if !slices.ContainsFunc(reported, func(alternative upstreamKey) bool {
				return strings.EqualFold(alternative.ID, key.ID) && strings.TrimSpace(alternative.Armor) == armor
			}) {
				agreed = false
				break
			}
		}
		if !agreed {
			continue
		}
		_, err = openpgp.CheckDetachedSignatureAndHash(ring, bytes.NewReader(sums), bytes.NewReader(signature),
			[]crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}, nil)
		if err == nil {
			return armor, nil
		}
	}
	return "", fmt.Errorf("%w: no configured signer verified the release checksum list", ErrUnverified)
}
