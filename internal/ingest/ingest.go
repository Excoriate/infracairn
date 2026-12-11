// Package ingest verifies uploads before a candidate release can reference them.
package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
)

var (
	ErrInvalid = errors.New("invalid release upload")
	ErrTrust   = errors.New("provider signer is not authorized")
)

// Input is a regular file in operator-owned staging. Inputs must remain
// unchanged until Prepare returns. The caller owns removing all staged files.
type Input struct {
	Path string
	Size int64
}

// Prepare checks artifact identity, layout, and any provider signature before
// storing the unchanged bytes. A signature made by the supplied key establishes
// integrity; an admission policy is a separate choice.
func Prepare(ctx context.Context, manifest catalog.Manifest, files map[string]Input, store blob.Store) (catalog.Manifest, error) {
	return prepare(ctx, manifest, files, store, nil)
}

// PrepareTrusted also requires a provider signer to match a full primary-key
// fingerprint supplied by the caller's trust policy. An empty list denies all
// providers. Module handling is the same as Prepare.
func PrepareTrusted(ctx context.Context, manifest catalog.Manifest, files map[string]Input, store blob.Store, allowedFingerprints []string) (catalog.Manifest, error) {
	return prepare(ctx, manifest, files, store, &allowedFingerprints)
}

func prepare(ctx context.Context, manifest catalog.Manifest, files map[string]Input, store blob.Store, trust *[]string) (catalog.Manifest, error) {
	if err := ctx.Err(); err != nil {
		return catalog.Manifest{}, err
	}
	if store == nil {
		return catalog.Manifest{}, errors.New("blob storage is required")
	}

	// These fields are derived from the archive and signing key. Validate a copy
	// with placeholders so an upload cannot inject the final identity or docs.
	manifest.Readme, manifest.Contract = "", nil
	shape := manifest
	if shape.Key != nil {
		key := *shape.Key
		key.ID, key.Fingerprint = "derived", "derived"
		shape.Key = &key
	}
	if err := shape.Validate(); err != nil {
		return catalog.Manifest{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	manifest = manifest.Normalize()
	artifacts := manifest.Artifacts()
	if len(files) != len(artifacts) {
		return catalog.Manifest{}, invalid("uploaded files do not match the manifest")
	}
	for _, artifact := range artifacts {
		input, ok := files[artifact.Filename]
		if !ok || input.Size != artifact.Size {
			return catalog.Manifest{}, fmt.Errorf("%w: missing file or wrong size for %q", ErrInvalid, artifact.Filename)
		}
		if input.Size > artifactLimit(manifest, artifact) {
			return catalog.Manifest{}, fmt.Errorf("%w: %q exceeds the file size limit", ErrInvalid, artifact.Filename)
		}
		if err := verifyInput(ctx, input, artifact); err != nil {
			return catalog.Manifest{}, err
		}
	}

	var err error
	if manifest.Kind == catalog.Module {
		manifest.Readme, manifest.Contract, err = inspectModule(ctx, files[manifest.Archive.Filename], manifest.Archive.Filename, manifest.ModuleSubdir)
	} else {
		manifest.Key, err = verifyProvider(ctx, manifest, files, trust)
	}
	if err != nil {
		return catalog.Manifest{}, err
	}
	if err := manifest.Validate(); err != nil {
		return catalog.Manifest{}, fmt.Errorf("%w: verified metadata: %w", ErrInvalid, err)
	}

	// On storage failure an immutable but unreferenced blob may remain. The
	// caller must not create the catalog candidate until every Put succeeds.
	for _, artifact := range artifacts {
		input, err := openInput(files[artifact.Filename])
		if err != nil {
			return catalog.Manifest{}, err
		}
		err = store.Put(ctx, artifact.SHA256, input, artifact.Size)
		if err := errors.Join(err, input.Close()); err != nil {
			return catalog.Manifest{}, fmt.Errorf("store %q: %w", artifact.Filename, err)
		}
	}
	return manifest, nil
}

func openInput(input Input) (*os.File, error) {
	// The API writes these files into a private staging directory. Still check
	// the entry type before opening so a substituted path cannot block on a pipe.
	entry, err := os.Lstat(input.Path)
	if err != nil || !entry.Mode().IsRegular() || entry.Size() != input.Size {
		return nil, invalid("staging input is not a regular file of the declared size")
	}
	f, err := os.Open(input.Path)
	if err != nil {
		return nil, invalid("staging input cannot be opened")
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(entry, info) || info.Size() != input.Size {
		_ = f.Close()
		return nil, invalid("staging input changed before inspection")
	}
	return f, nil
}

func artifactLimit(manifest catalog.Manifest, artifact catalog.Artifact) int64 {
	if manifest.Kind == catalog.Module {
		return maxModuleInputBytes
	}
	switch artifact.Filename {
	case manifest.Checksums.Filename:
		return maxChecksumBytes
	case manifest.Signature.Filename:
		return maxSignatureBytes
	default:
		return maxUploadBytes
	}
}

func verifyInput(ctx context.Context, input Input, artifact catalog.Artifact) error {
	f, err := openInput(input)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(contextReader{ctx, f}, artifact.Size+1))
	if err != nil {
		return err
	}
	if n != artifact.Size || hex.EncodeToString(h.Sum(nil)) != artifact.SHA256 {
		return fmt.Errorf("%w: size or SHA-256 differs for %q", ErrInvalid, artifact.Filename)
	}
	return nil
}

func invalid(detail string) error {
	return fmt.Errorf("%w: %s", ErrInvalid, detail)
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
