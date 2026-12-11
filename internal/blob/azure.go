package blob

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	azblobmodel "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
)

type azureBackend struct {
	container *container.Client
}

func newAzure(config Config) (*azureBackend, error) {
	if strings.TrimSpace(config.AzureContainer) == "" {
		return nil, errors.New("Azure Blob container is required")
	}
	var client *azblob.Client
	if config.AzureConnectionString != "" {
		if config.AzureEndpoint != "" {
			return nil, errors.New("choose either an Azure Blob endpoint or an Azure Blob connection string")
		}
		var err error
		client, err = azblob.NewClientFromConnectionString(config.AzureConnectionString, nil)
		if err != nil {
			// A parse error may include sensitive parts of the connection string.
			return nil, errors.New("invalid Azure Blob connection string")
		}
	} else {
		if err := credentialedEndpoint(config.AzureEndpoint); err != nil {
			return nil, fmt.Errorf("Azure Blob endpoint: %w", err)
		}
		credential, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("configure Azure default identity: %w", err)
		}
		client, err = azblob.NewClient(config.AzureEndpoint, credential, nil)
		if err != nil {
			return nil, fmt.Errorf("configure Azure Blob client: %w", err)
		}
	}
	if err := credentialedEndpoint(client.URL()); err != nil {
		return nil, fmt.Errorf("Azure Blob endpoint: %w", err)
	}
	return &azureBackend{container: client.ServiceClient().NewContainerClient(config.AzureContainer)}, nil
}

func (a *azureBackend) put(ctx context.Context, key string, source *os.File, size int64, _ string) error {
	client := a.container.NewBlockBlobClient(key)
	anyETag := azcore.ETag("*")
	conditions := &azblobmodel.AccessConditions{
		ModifiedAccessConditions: &azblobmodel.ModifiedAccessConditions{IfNoneMatch: &anyETag},
	}
	if size <= uploadPartBytes {
		_, err := client.Upload(ctx, streaming.NopCloser(io.NewSectionReader(source, 0, size)), &blockblob.UploadOptions{
			AccessConditions: conditions,
		})
		return azureWriteResult(err)
	}

	// Generate a separate set of block IDs for each attempt. A concurrent
	// staged upload must not acquire or reuse another attempt's blocks.
	var id [20]byte
	if _, err := rand.Read(id[:16]); err != nil {
		return err
	}
	blocks := make([]string, 0, (size+uploadPartBytes-1)/uploadPartBytes)
	for offset := int64(0); offset < size; offset += uploadPartBytes {
		n := min(uploadPartBytes, size-offset)
		binary.BigEndian.PutUint32(id[16:], uint32(len(blocks)))
		blockID := base64.StdEncoding.EncodeToString(id[:])
		data := streaming.NopCloser(io.NewSectionReader(source, offset, n))
		if _, err := client.StageBlock(ctx, blockID, data, nil); err != nil {
			return err
		}
		blocks = append(blocks, blockID)
	}
	// Explicit commit preserves If-None-Match on multipart as well as a
	// single PUT. Some SDK file-upload helpers omit it on the final request.
	_, err := client.CommitBlockList(ctx, blocks, &blockblob.CommitBlockListOptions{
		AccessConditions: conditions,
	})
	return azureWriteResult(err)
}

func (a *azureBackend) open(ctx context.Context, key string) (io.ReadCloser, error) {
	response, err := a.container.NewBlockBlobClient(key).DownloadStream(ctx, nil)
	var service *azcore.ResponseError
	if errors.As(err, &service) && service.StatusCode == http.StatusNotFound && service.ErrorCode != "ContainerNotFound" {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return response.NewRetryReader(ctx, nil), nil
}

func azureWriteResult(err error) error {
	var service *azcore.ResponseError
	if errors.As(err, &service) {
		switch service.ErrorCode {
		case "ConditionNotMet", "BlobAlreadyExists", "InvalidBlockList":
			// A winning commit can discard another attempt's uncommitted
			// blocks. The store verifies that the committed bytes exist and
			// match before treating an ambiguous conflict as a success.
			return &writeConflict{cause: err}
		}
	}
	return err
}
