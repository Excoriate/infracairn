package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type filesystem struct {
	directory string
}

func newFilesystem(directory string) (*filesystem, string, error) {
	if directory == "" {
		return nil, "", errors.New("filesystem blob directory is required")
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return nil, "", fmt.Errorf("resolve filesystem blob directory: %w", err)
	}
	stage := filepath.Join(directory, ".staging")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return nil, "", fmt.Errorf("create filesystem blob directory: %w", err)
	}
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, "", fmt.Errorf("resolve created filesystem blob directory: %w", err)
	}
	return &filesystem{directory: directory}, filepath.Join(directory, ".staging"), nil
}

func (f *filesystem) put(ctx context.Context, key string, source *os.File, _ int64, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := source.Sync(); err != nil {
		return fmt.Errorf("flush staged blob: %w", err)
	}
	root, err := os.OpenRoot(f.directory)
	if err != nil {
		return err
	}
	defer root.Close()
	key = filepath.FromSlash(key)
	shard := filepath.Dir(key)
	if err := root.MkdirAll(shard, 0o700); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	sourceName, err := filepath.Rel(f.directory, source.Name())
	if err != nil {
		return err
	}
	if err := root.Link(sourceName, key); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("link immutable blob: %w", err)
	}
	// The separate directory syncs also cover the first object written to a
	// new shard. A repeated Put repairs a crash before metadata publication.
	for _, path := range []string{shard, filepath.Dir(shard), "."} {
		dir, err := root.Open(path)
		if err != nil {
			return err
		}
		if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
			return fmt.Errorf("flush blob directory: %w", err)
		}
	}
	return nil
}

func (f *filesystem) open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(f.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.FromSlash(key)
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: backend entry is not a regular file", ErrIntegrity)
	}
	file, err := root.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: backend entry changed during open", ErrIntegrity)
	}
	return file, nil
}
