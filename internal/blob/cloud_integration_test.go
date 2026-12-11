package blob

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// These opt-in tests create scratch resources only against loopback emulators.
// They exercise the real SDK adapters, not production cloud identity.
func TestS3Emulator(t *testing.T) {
	endpoint := os.Getenv("INFRACAIRN_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set INFRACAIRN_TEST_S3_ENDPOINT to run against a loopback S3-compatible service")
	}
	requireLoopback(t, endpoint)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	bucket := "infracairn-blob-test-" + fmt.Sprint(time.Now().UnixNano())
	store, err := OpenStore(ctx, Config{
		Backend: "s3", S3Endpoint: endpoint, S3Bucket: bucket,
		S3Region: "us-east-1", S3UsePathStyle: true, SpoolDirectory: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := store.(*verifiedStore).backend.(*s3Backend)
	if _, err := raw.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := raw.client.DeleteBucket(cleanup, &s3.DeleteBucketInput{Bucket: &bucket})
		if err != nil {
			t.Errorf("remove scratch bucket: %v", err)
		}
	})
	for _, content := range emulatorFixtures() {
		key, _ := objectKey(testDigest(content))
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if _, err := raw.client.DeleteObject(cleanup, &s3.DeleteObjectInput{
				Bucket: &bucket, Key: &key,
			}); err != nil {
				t.Errorf("remove scratch object: %v", err)
			}
		})
		// First establish the happy path. Then replace it out-of-band with a
		// faulty fixture. A missing write condition would overwrite this
		// existing object and produce an incorrectly green test run.
		verifyConcurrentPuts(t, store, content)
		verifyStoreRoundTrip(t, store, content)
		incorrect := bytes.Repeat([]byte{0}, len(content))
		if _, err := raw.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &bucket, Key: &key, Body: bytes.NewReader(incorrect),
			ContentLength: aws.Int64(int64(len(incorrect))),
		}); err != nil {
			t.Fatal(err)
		}
		verifyRetryRefusesCorruption(t, store, content)
	}
}

func TestAzureEmulator(t *testing.T) {
	connection := os.Getenv("INFRACAIRN_TEST_AZURE_CONNECTION_STRING")
	if connection == "" {
		t.Skip("set INFRACAIRN_TEST_AZURE_CONNECTION_STRING to run against loopback Azurite")
	}
	base, err := azblob.NewClientFromConnectionString(connection, nil)
	if err != nil {
		t.Fatal("invalid fixture Azure storage connection")
	}
	requireLoopback(t, base.URL())
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	name := "infracairn-blob-test-" + fmt.Sprint(time.Now().UnixNano())
	store, err := OpenStore(ctx, Config{
		Backend: "azure", AzureConnectionString: connection, AzureContainer: name,
		SpoolDirectory: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := store.(*verifiedStore).backend.(*azureBackend)
	if _, err := raw.container.Create(ctx, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := raw.container.Delete(cleanup, nil); err != nil {
			t.Errorf("remove scratch container: %v", err)
		}
	})
	for _, content := range emulatorFixtures() {
		key, _ := objectKey(testDigest(content))
		verifyConcurrentPuts(t, store, content)
		verifyStoreRoundTrip(t, store, content)
		incorrect := bytes.Repeat([]byte{0}, len(content))
		if _, err := raw.container.NewBlockBlobClient(key).Upload(ctx, streaming.NopCloser(bytes.NewReader(incorrect)), nil); err != nil {
			t.Fatal(err)
		}
		verifyRetryRefusesCorruption(t, store, content)
	}
}

func requireLoopback(t *testing.T, endpoint string) {
	t.Helper()
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("integration tests permit literal loopback endpoints only")
	}
}

func emulatorFixtures() [][]byte {
	return [][]byte{
		[]byte("small registry artifact"),
		bytes.Repeat([]byte{0x42}, int(uploadPartBytes)+1),
	}
}

func verifyRetryRefusesCorruption(t *testing.T, store Store, content []byte) {
	t.Helper()
	digest := testDigest(content)
	if err := store.Put(t.Context(), digest, bytes.NewReader(content), int64(len(content))); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("retry accepted a changed digest: %v", err)
	}
	if blob, err := store.Open(t.Context(), digest); blob != nil || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("corrupted object became readable: %v", err)
	}
}
