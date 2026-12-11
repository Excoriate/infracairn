package auditcopy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Import verifies the complete incoming stream and atomically installs an
// owner-readable archive file. It accepts a byte-identical verified retry.
// It never opens a live registry database or activates policy.
func Import(ctx context.Context, input io.Reader, destinationPath string, trust Trust) (Manifest, error) {
	if input == nil || destinationPath == "" {
		return Manifest{}, fmt.Errorf("%w: archive input and destination file are required", ErrFormat)
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	directory := filepath.Dir(destinationPath)
	tmp, err := os.CreateTemp(directory, ".infracairn-audit-import-*")
	if err != nil {
		return Manifest{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	archiveHash := sha256.New()
	manifest, err := Verify(ctx, io.TeeReader(input, io.MultiWriter(tmp, archiveHash)), trust)
	if err != nil {
		return Manifest{}, err
	}
	if err := tmp.Chmod(0o400); err != nil {
		return Manifest{}, err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return Manifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if err := os.Link(tmp.Name(), destinationPath); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return Manifest{}, err
		}
		if err := verifyExisting(ctx, destinationPath, trust, archiveHash.Sum(nil)); err != nil {
			return Manifest{}, err
		}
	}
	parent, err := os.Open(directory)
	if err != nil {
		return Manifest{}, err
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func verifyExisting(ctx context.Context, path string, trust Trust, expected []byte) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: examine current file: %w", ErrConflict, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 {
		return fmt.Errorf("%w: expected a private read-only audit archive", ErrConflict)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: read current archive: %w", ErrConflict, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm() != 0o400 {
		return fmt.Errorf("%w: current archive changed while opening", ErrConflict)
	}
	archiveHash := sha256.New()
	if _, err := Verify(ctx, io.TeeReader(file, archiveHash), trust); err != nil {
		if cancelErr := ctx.Err(); cancelErr != nil {
			return cancelErr
		}
		return fmt.Errorf("%w: current archive failed verification", ErrConflict)
	}
	if !bytes.Equal(archiveHash.Sum(nil), expected) {
		return fmt.Errorf("%w: current archive has different bytes", ErrConflict)
	}
	return nil
}
