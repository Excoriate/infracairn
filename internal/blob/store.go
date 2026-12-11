// Package blob stores immutable, SHA-256-addressed registry artifacts.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
)

var (
	ErrNotFound  = errors.New("blob not found")
	ErrDigest    = errors.New("blob digest must be 64 lowercase hexadecimal characters")
	ErrIntegrity = errors.New("blob integrity check failed")
	ErrSize      = errors.New("blob size is invalid")
)

const (
	DefaultMaxObjectBytes int64 = 1 << 30
	MaxObjectBytes        int64 = 64 << 30
	uploadPartBytes       int64 = 16 << 20
)

// Store accepts only the SHA-256 digest of the bytes being uploaded. Put returns
// success after the stored bytes have been verified. Successful Open calls expose
// a verified, seekable snapshot. Callers must close it to reclaim spool space.
type Store interface {
	Put(ctx context.Context, digest string, data io.Reader, size int64) error
	Open(ctx context.Context, digest string) (io.ReadCloser, error)
}

// Config configures a single active blob backend. Cloud credentials normally
// come from the provider's default credential chain. An Azure connection
// string is an explicit alternate credential, useful for local emulation.
type Config struct {
	Backend               string
	Directory             string
	SpoolDirectory        string
	MaxObjectBytes        int64
	S3Bucket              string
	S3Region              string
	S3Endpoint            string
	S3UsePathStyle        bool
	AzureContainer        string
	AzureEndpoint         string
	AzureConnectionString string
}

// backend.put returns nil for a completed write or a known existing object. A
// conditional race with an ambiguous result is returned as *writeConflict.
type backend interface {
	put(ctx context.Context, key string, source *os.File, size int64, digest string) error
	open(ctx context.Context, key string) (io.ReadCloser, error)
}

type verifiedStore struct {
	backend backend
	putDir  string
	openDir string
	limit   int64
	id      string
}

func OpenStore(ctx context.Context, config Config) (Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit := config.MaxObjectBytes
	if limit == 0 {
		limit = DefaultMaxObjectBytes
	}
	if limit < 0 || limit > MaxObjectBytes {
		return nil, fmt.Errorf("%w: object limit must be at most %d bytes", ErrSize, MaxObjectBytes)
	}
	s := &verifiedStore{limit: limit, putDir: config.SpoolDirectory, openDir: config.SpoolDirectory}
	if config.SpoolDirectory != "" {
		if err := os.MkdirAll(config.SpoolDirectory, 0o700); err != nil {
			return nil, fmt.Errorf("create blob spool directory: %w", err)
		}
	}
	var err error
	switch config.Backend {
	case "", "filesystem":
		s.backend, s.putDir, err = newFilesystem(config.Directory)
		if s.openDir == "" {
			s.openDir = s.putDir
		}
	case "s3":
		s.backend, err = newS3(ctx, config)
	case "azure":
		s.backend, err = newAzure(config)
	default:
		return nil, fmt.Errorf("unsupported blob backend %q", config.Backend)
	}
	if err != nil {
		return nil, err
	}
	s.id = layoutID(s.backend)
	return s, nil
}

// LocationID identifies the actual opened storage layout without including
// credentials. It is defined only for the production adapters in this package.
func LocationID(store Store) (string, error) {
	verified, ok := store.(*verifiedStore)
	if !ok || verified.id == "" {
		return "", errors.New("storage lacks a verified layout identity")
	}
	return verified.id, nil
}

// SnapshotPath resolves the private file owned by a verified Open reader. The
// caller may read it until the reader closes, which removes the snapshot.
func SnapshotPath(reader io.ReadCloser) (string, bool) {
	snapshot, ok := reader.(*spool)
	if !ok {
		return "", false
	}
	return snapshot.Name(), true
}

func layoutID(b backend) string {
	var kind string
	var location []string
	switch adapter := b.(type) {
	case *filesystem:
		kind, location = "filesystem", []string{adapter.directory}
	case *s3Backend:
		kind = "s3"
		opts := adapter.client.Options()
		if opts.BaseEndpoint != nil {
			location = []string{normalizedEndpoint(*opts.BaseEndpoint), adapter.bucket}
		} else {
			location = []string{"aws", opts.Region, adapter.bucket}
		}
	case *azureBackend:
		kind, location = "azure", []string{normalizedEndpoint(adapter.container.URL())}
	default:
		return ""
	}
	data, _ := json.Marshal(append([]string{kind}, location...))
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func normalizedEndpoint(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment, u.RawFragment = "", "", ""
	u.User, u.ForceQuery = nil, false
	return u.String()
}

func objectKey(digest string) (string, error) {
	if len(digest) != sha256.Size*2 {
		return "", ErrDigest
	}
	for i := range len(digest) {
		c := digest[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return "", ErrDigest
		}
	}
	return "sha256/" + digest[:2] + "/" + digest, nil
}

func (s *verifiedStore) Put(ctx context.Context, digest string, data io.Reader, size int64) error {
	key, err := objectKey(digest)
	if err != nil {
		return err
	}
	if size < 0 || size > s.limit {
		return fmt.Errorf("%w: expected 0 through %d bytes", ErrSize, s.limit)
	}
	if data == nil {
		return fmt.Errorf("%w: missing blob body", ErrSize)
	}
	staged, err := newSpool(s.putDir)
	if err != nil {
		return err
	}
	defer func() { _ = staged.Close() }()
	if err := verifyCopy(ctx, staged, data, digest, size, size); err != nil {
		return err
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind staged blob: %w", err)
	}
	writeErr := s.backend.put(ctx, key, staged.File, size, digest)
	var conflict *writeConflict
	if writeErr != nil && !errors.As(writeErr, &conflict) {
		return fmt.Errorf("store blob: %w", writeErr)
	}
	if err := s.verifyStored(ctx, io.Discard, key, digest, size); err != nil {
		return fmt.Errorf("verify stored blob: %w", errors.Join(err, writeErr))
	}
	return nil
}

func (s *verifiedStore) Open(ctx context.Context, digest string) (io.ReadCloser, error) {
	key, err := objectKey(digest)
	if err != nil {
		return nil, err
	}
	staged, err := newSpool(s.openDir)
	if err != nil {
		return nil, err
	}
	if err := s.verifyStored(ctx, staged, key, digest, -1); err != nil {
		_ = staged.Close()
		return nil, fmt.Errorf("open verified blob: %w", err)
	}
	if _, err := staged.Seek(0, io.SeekStart); err != nil {
		_ = staged.Close()
		return nil, fmt.Errorf("rewind verified blob: %w", err)
	}
	return staged, nil
}

func (s *verifiedStore) verifyStored(ctx context.Context, dst io.Writer, key, digest string, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	source, err := s.backend.open(ctx, key)
	if err != nil {
		return err
	}
	err = verifyCopy(ctx, dst, source, digest, s.limit, size)
	return errors.Join(err, source.Close())
}

func verifyCopy(ctx context.Context, dst io.Writer, src io.Reader, digest string, limit, exactSize int64) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(contextReader{ctx: ctx, reader: src}, limit+1))
	if err != nil {
		return fmt.Errorf("read blob: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if n > limit || (exactSize >= 0 && n != exactSize) {
		return fmt.Errorf("%w: read %d bytes with maximum %d and declared size %d", ErrSize, n, limit, exactSize)
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return ErrIntegrity
	}
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(b)
}

type spool struct {
	*os.File
	closed sync.Once
	err    error
}

func newSpool(dir string) (*spool, error) {
	f, err := os.CreateTemp(dir, "infracairn-blob-*")
	if err != nil {
		return nil, fmt.Errorf("stage blob: %w", err)
	}
	return &spool{File: f}, nil
}

func (s *spool) Close() error {
	s.closed.Do(func() {
		s.err = errors.Join(s.File.Close(), os.Remove(s.Name()))
	})
	return s.err
}

type writeConflict struct {
	cause error
}

func (e *writeConflict) Error() string { return e.cause.Error() }
func (e *writeConflict) Unwrap() error { return e.cause }

// credentialedEndpoint excludes URL query credentials, fragments and plaintext
// network destinations. Plain HTTP is reserved for a loopback emulator.
func credentialedEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return errors.New("blob endpoint must be an absolute URL without credentials, queries or fragments")
	}
	host := u.Hostname()
	if u.Scheme == "https" || (u.Scheme == "http" && (strings.EqualFold(host, "localhost") || net.ParseIP(host).IsLoopback())) {
		return nil
	}
	return errors.New("blob endpoint requires HTTPS outside loopback")
}
