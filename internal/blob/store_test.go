package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestFilesystemValidatesBeforePublishing(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(t.Context(), Config{Directory: dir, MaxObjectBytes: 3})
	if err != nil {
		t.Fatal(err)
	}
	digest := testDigest([]byte("abc"))
	cases := []struct {
		name   string
		digest string
		body   string
		size   int64
		want   error
	}{
		{name: "invalid digest", digest: strings.Repeat("a", 61) + "/..", body: "abc", size: 3, want: ErrDigest},
		{name: "upper case", digest: strings.ToUpper(digest), body: "abc", size: 3, want: ErrDigest},
		{name: "short body", digest: digest, body: "ab", size: 3, want: ErrSize},
		{name: "long body", digest: digest, body: "abcd", size: 3, want: ErrSize},
		{name: "over limit", digest: digest, body: "abc", size: 4, want: ErrSize},
		{name: "unknown size", digest: digest, body: "abc", size: -1, want: ErrSize},
		{name: "wrong bytes", digest: digest, body: "xyz", size: 3, want: ErrIntegrity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.Put(t.Context(), tc.digest, strings.NewReader(tc.body), tc.size)
			if !errors.Is(err, tc.want) {
				t.Fatalf("put error = %v, want %v", err, tc.want)
			}
			if _, err := store.Open(t.Context(), digest); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unverified object became readable: %v", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := store.Put(ctx, digest, strings.NewReader("abc"), 3); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled put error = %v", err)
	}
	verifyStoreRoundTrip(t, store, []byte("abc"))
	verifyStoreRoundTrip(t, store, nil)
	entries, err := os.ReadDir(filepath.Join(dir, ".staging"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("staging directory has %d entries: %v", len(entries), err)
	}
}

func TestFilesystemConcurrentWritesAndCorruption(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(t.Context(), Config{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("public fixture with exact bytes")
	digest := testDigest(content)
	verifyConcurrentPuts(t, store, content)
	key, err := objectKey(digest)
	if err != nil {
		t.Fatal(err)
	}
	// A snapshot returned by Open remains bound to its verified bytes even
	// if an actor outside the registry corrupts the backend afterwards.
	snapshot, err := store.Open(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	corrupt := bytes.Repeat([]byte{0}, len(content))
	path := filepath.Join(dir, filepath.FromSlash(key))
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(snapshot)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("snapshot changed after open: %v", err)
	}

	if reader, err := store.Open(t.Context(), digest); reader != nil || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("corrupted backend file exposed: %v", err)
	}
	if err := store.Put(t.Context(), digest, bytes.NewReader(content), int64(len(content))); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("retry accepted a corrupted file: %v", err)
	}
	got, err = os.ReadFile(path)
	if err != nil || !bytes.Equal(got, corrupt) {
		t.Fatalf("retry overwrote the underlying blob: %v", err)
	}
}

func TestFilesystemRejectsNonRegularDestination(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(t.Context(), Config{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("bytes under an unsafe file type")
	digest := testDigest(content)
	key, _ := objectKey(digest)
	name := filepath.Join(dir, filepath.FromSlash(key))
	if err := os.MkdirAll(name, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(t.Context(), digest); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("directory accepted as artifact: %v", err)
	}
}

func TestCredentialedEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"https://private.example:443",
		"https://blob.example/some-base",
		"http://localhost:9000",
		"http://127.0.0.1:10000",
		"http://[::1]:10000",
	} {
		if err := credentialedEndpoint(endpoint); err != nil {
			t.Errorf("valid endpoint rejected: %v", err)
		}
	}
	for _, endpoint := range []string{
		"",
		"ftp://localhost",
		"http://not-local.example",
		"https://private.example/?key=value",
		"https://private.example/#fragment",
		"https://fixture:placeholder@private.example/",
	} {
		if err := credentialedEndpoint(endpoint); err == nil {
			t.Error("unsafe endpoint accepted")
		}
	}
}

func verifyConcurrentPuts(t *testing.T, store Store, content []byte) {
	t.Helper()
	ctx := t.Context()
	digest := testDigest(content)
	const publishers = 6
	errs := make(chan error, publishers)
	start := make(chan struct{})
	var running sync.WaitGroup
	for range publishers {
		running.Go(func() {
			<-start
			errs <- store.Put(ctx, digest, bytes.NewReader(content), int64(len(content)))
		})
	}
	close(start)
	running.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent same-digest write failed: %v", err)
		}
	}
	verifyStoreOpen(t, store, content)
}

func verifyStoreRoundTrip(t *testing.T, store Store, content []byte) {
	t.Helper()
	digest := testDigest(content)
	for range 2 {
		if err := store.Put(t.Context(), digest, bytes.NewReader(content), int64(len(content))); err != nil {
			t.Fatalf("store artifact: %v", err)
		}
	}
	verifyStoreOpen(t, store, content)
}

func verifyStoreOpen(t *testing.T, store Store, content []byte) {
	t.Helper()
	reader, err := store.Open(t.Context(), testDigest(content))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("artifact read = %d bytes, want %d exact bytes, error = %v", len(got), len(content), err)
	}
	seeker, ok := reader.(io.Seeker)
	if !ok {
		t.Fatal("snapshot must be seekable")
	}
	if _, err := seeker.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("artifact read after rewind = %d bytes, error = %v", len(got), err)
	}
}

func testDigest(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}
