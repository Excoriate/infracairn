package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Excoriate/infracairn/internal/attestation"
)

var (
	ErrAttestationLimit     = errors.New("artifact attestation limit reached for release")
	ErrAttestationIntegrity = errors.New("stored artifact attestation failed exact verification")
)

const (
	maxReleaseAttestations = 256
	attestationStatus      = "publisher-submitted"
)

var attestationDDL = []string{
	`CREATE TABLE IF NOT EXISTS artifact_attestations (
		id TEXT PRIMARY KEY, release_id TEXT NOT NULL REFERENCES releases(id), namespace TEXT NOT NULL,
		archive_digest TEXT NOT NULL, os TEXT NOT NULL, arch TEXT NOT NULL,
		format TEXT NOT NULL, document_digest TEXT NOT NULL, key_id TEXT NOT NULL, key_digest TEXT NOT NULL,
		specification_version TEXT NOT NULL, actor TEXT NOT NULL, observed_at BIGINT NOT NULL,
		document BYTEA NOT NULL, signature BYTEA NOT NULL, public_key BYTEA NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS artifact_attestations_release ON artifact_attestations(release_id,observed_at DESC,id)`,
}

type ArtifactAttestation struct {
	attestation.Summary
	ID              string    `json:"id"`
	Actor           string    `json:"actor"`
	Status          string    `json:"status"`
	SignerKeySHA256 string    `json:"signer_key_sha256"`
	ObservedAt      time.Time `json:"observed_at"`
}

type ArtifactAttestationDocument struct {
	ArtifactAttestation
	Document  []byte `json:"document"`
	Signature []byte `json:"signature"`
}

const attestationColumns = `a.id,a.release_id,a.namespace,a.archive_digest,a.os,a.arch,a.format,a.document_digest,
	a.key_id,a.key_digest,a.specification_version,a.actor,a.observed_at`

// Recovered catalogs only carry the projection authorized by their bundle.
// This table's independent records are outside the current bundle format.
const attestationFrom = ` FROM artifact_attestations a JOIN recovery_control rc ON rc.id=1 AND rc.sealed=FALSE`

// RecordArtifactAttestation stores optional, namespace-signed publisher data.
// The caller authenticates and authorizes actor in the release namespace.
func (d *DB) RecordArtifactAttestation(ctx context.Context, s attestation.Submission, trust attestation.Trust, actor string) (ArtifactAttestation, bool, error) {
	if !hexDigest.MatchString(s.ReleaseID) {
		return ArtifactAttestation{}, false, attestation.ErrBinding
	}
	if err := ValidateActor(actor); err != nil {
		return ArtifactAttestation{}, false, err
	}
	var result ArtifactAttestation
	var created bool
	err := d.withTransaction(ctx, func(tx *sql.Tx) error {
		if err := guardCatalogWrite(ctx, tx); err != nil {
			return err
		}
		release, err := readRelease(ctx, tx, s.ReleaseID)
		if err != nil {
			return err
		}
		if release.Access != Candidate && release.Access != Active {
			return ErrState
		}
		expected, err := artifactBinding(release, s.OS, s.Arch)
		if err != nil {
			return err
		}
		summary, err := attestation.Verify(s, expected, trust)
		if err != nil {
			return err
		}
		key := trust[expected.Namespace][s.KeyID]
		keyDigest := Digest(key)
		id := attestationID(summary, keyDigest)
		existing, existingKey, err := readArtifactAttestation(ctx, tx, s.ReleaseID, id)
		if err == nil {
			if err := verifyStoredAttestation(existing, expected, existingKey); err != nil {
				return err
			}
			if !bytes.Equal(existing.Document, s.Document) || !bytes.Equal(existing.Signature, s.Signature) || !bytes.Equal(existingKey, key) {
				return ErrConflict
			}
			result = existing.ArtifactAttestation
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifact_attestations WHERE release_id=$1`, s.ReleaseID).Scan(&count); err != nil {
			return err
		}
		if count >= maxReleaseAttestations {
			return ErrAttestationLimit
		}
		now := d.now().UTC().Truncate(time.Millisecond)
		if _, err := tx.ExecContext(ctx, `INSERT INTO artifact_attestations(id,release_id,namespace,archive_digest,os,arch,format,
			document_digest,key_id,key_digest,specification_version,actor,observed_at,document,signature,public_key)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			id, summary.ReleaseID, summary.Namespace, summary.ArchiveSHA256, summary.OS, summary.Arch, summary.Format,
			summary.DocumentSHA256, summary.KeyID, keyDigest, summary.SpecificationVersion, actor, now.UnixMilli(), s.Document, s.Signature, []byte(key)); err != nil {
			return err
		}
		if err := d.event(ctx, tx, summary.Namespace, summary.ReleaseID, actor, "release.attestation_recorded", id); err != nil {
			return err
		}
		result = ArtifactAttestation{Summary: summary, ID: id, Actor: actor, Status: attestationStatus, SignerKeySHA256: keyDigest, ObservedAt: now}
		created = true
		return nil
	})
	if err != nil {
		return ArtifactAttestation{}, false, err
	}
	return result, created, nil
}

func artifactBinding(release Release, os, arch string) (attestation.Binding, error) {
	binding := attestation.Binding{Namespace: release.Manifest.Namespace, ReleaseID: release.ID}
	switch release.Manifest.Kind {
	case Module:
		if release.Manifest.Archive == nil || os != "" || arch != "" {
			return attestation.Binding{}, attestation.ErrBinding
		}
		binding.ArchiveSHA256 = release.Manifest.Archive.SHA256
	case Provider, Mirror:
		platform, ok := release.Manifest.Platform(os, arch)
		if !ok || os == "" || arch == "" {
			return attestation.Binding{}, attestation.ErrBinding
		}
		binding.ArchiveSHA256, binding.OS, binding.Arch = platform.SHA256, os, arch
	default:
		return attestation.Binding{}, attestation.ErrBinding
	}
	return binding, nil
}

func attestationID(summary attestation.Summary, keyDigest string) string {
	// Summary and key fingerprint contain only a fixed set of string fields.
	encoded, _ := json.Marshal(struct {
		attestation.Summary
		KeySHA256 string `json:"signer_key_sha256"`
	}{summary, keyDigest})
	return Digest(append([]byte("infracairn-attestation-record-v1\x00"), encoded...))
}

// ArtifactAttestations returns bounded metadata for one release. HTTP and
// other exposed callers enforce the release's visibility before calling it.
func (d *DB) ArtifactAttestations(ctx context.Context, releaseID string) ([]ArtifactAttestation, error) {
	if !hexDigest.MatchString(releaseID) {
		return nil, ErrNotFound
	}
	rows, err := d.sql.QueryContext(ctx, `SELECT `+attestationColumns+attestationFrom+`
		WHERE a.release_id=$1 ORDER BY a.observed_at DESC,a.id LIMIT $2`, releaseID, maxReleaseAttestations+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := []ArtifactAttestation{}
	for rows.Next() {
		if len(results) >= maxReleaseAttestations {
			return nil, ErrAttestationIntegrity
		}
		var record ArtifactAttestation
		if err := scanArtifactAttestation(rows, &record); err != nil {
			return nil, err
		}
		results = append(results, record)
	}
	return results, rows.Err()
}

func scanArtifactAttestation(s scanner, result *ArtifactAttestation, extras ...any) error {
	var observedAt int64
	fields := []any{&result.ID, &result.ReleaseID, &result.Namespace, &result.ArchiveSHA256, &result.OS, &result.Arch,
		&result.Format, &result.DocumentSHA256, &result.KeyID, &result.SignerKeySHA256, &result.SpecificationVersion,
		&result.Actor, &observedAt}
	if err := s.Scan(append(fields, extras...)...); err != nil {
		return mapNotFound(err)
	}
	if !hexDigest.MatchString(result.SignerKeySHA256) || ValidateActor(result.Actor) != nil || result.ID != attestationID(result.Summary, result.SignerKeySHA256) {
		return ErrAttestationIntegrity
	}
	result.ObservedAt, result.Status = time.UnixMilli(observedAt).UTC(), attestationStatus
	return nil
}

// ArtifactAttestation verifies the raw document, signature, release binding,
// and the key recorded when the submission was admitted. It validates a
// historical observation. The caller still enforces the release read scope.
func (d *DB) ArtifactAttestation(ctx context.Context, releaseID, recordID string) (ArtifactAttestationDocument, error) {
	if !hexDigest.MatchString(releaseID) || !hexDigest.MatchString(recordID) {
		return ArtifactAttestationDocument{}, ErrNotFound
	}
	result, key, err := readArtifactAttestation(ctx, d.sql, releaseID, recordID)
	if err != nil {
		return ArtifactAttestationDocument{}, err
	}
	release, err := readRelease(ctx, d.sql, releaseID)
	if err != nil {
		return ArtifactAttestationDocument{}, err
	}
	expected, err := artifactBinding(release, result.OS, result.Arch)
	if err != nil {
		return ArtifactAttestationDocument{}, ErrAttestationIntegrity
	}
	if err := verifyStoredAttestation(result, expected, key); err != nil {
		return ArtifactAttestationDocument{}, err
	}
	return result, nil
}

func readArtifactAttestation(ctx context.Context, q queryer, releaseID, recordID string) (ArtifactAttestationDocument, []byte, error) {
	var result ArtifactAttestationDocument
	var key []byte
	row := q.QueryRowContext(ctx, `SELECT `+attestationColumns+`,a.document,a.signature,a.public_key`+attestationFrom+`
		WHERE a.release_id=$1 AND a.id=$2`, releaseID, recordID)
	if err := scanArtifactAttestation(row, &result.ArtifactAttestation, &result.Document, &result.Signature, &key); err != nil {
		return ArtifactAttestationDocument{}, nil, err
	}
	return result, key, nil
}

func verifyStoredAttestation(result ArtifactAttestationDocument, expected attestation.Binding, key []byte) error {
	if Digest(key) != result.SignerKeySHA256 {
		return ErrAttestationIntegrity
	}
	s := attestation.Submission{Binding: result.Binding, Format: result.Format, Document: result.Document, KeyID: result.KeyID, Signature: result.Signature}
	verified, err := attestation.Verify(s, expected, attestation.Trust{expected.Namespace: {result.KeyID: ed25519.PublicKey(key)}})
	if err != nil || verified != result.Summary {
		return ErrAttestationIntegrity
	}
	return nil
}
