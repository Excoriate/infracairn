package blob

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type s3Backend struct {
	client *s3.Client
	bucket string
}

func newS3(ctx context.Context, config Config) (*s3Backend, error) {
	if strings.TrimSpace(config.S3Bucket) == "" {
		return nil, errors.New("S3 bucket is required")
	}
	var options []func(*awsconfig.LoadOptions) error
	if config.S3Region != "" {
		options = append(options, awsconfig.WithRegion(config.S3Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return nil, errors.New("S3 region is required")
	}
	client := s3.NewFromConfig(cfg, func(opts *s3.Options) {
		opts.UsePathStyle = config.S3UsePathStyle
		if config.S3Endpoint != "" {
			opts.BaseEndpoint = aws.String(config.S3Endpoint)
		}
		// The application verifies SHA-256 itself. Use optional SDK flexible
		// checksums only where the API needs them, including compatible servers.
		opts.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		opts.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	if endpoint := client.Options().BaseEndpoint; endpoint != nil {
		if err := credentialedEndpoint(*endpoint); err != nil {
			return nil, fmt.Errorf("S3 endpoint: %w", err)
		}
	}
	return &s3Backend{client: client, bucket: config.S3Bucket}, nil
}

func (s *s3Backend) put(ctx context.Context, key string, source *os.File, size int64, digest string) error {
	if size > uploadPartBytes {
		return s.putMultipart(ctx, key, source, size)
	}
	checksum, err := hex.DecodeString(digest)
	if err != nil {
		return ErrDigest
	}
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:         aws.String(s.bucket),
		Key:            aws.String(key),
		Body:           io.NewSectionReader(source, 0, size),
		ContentLength:  aws.Int64(size),
		ContentType:    aws.String("application/octet-stream"),
		ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(checksum)),
		IfNoneMatch:    aws.String("*"),
	})
	return s3WriteResult(err)
}

func (s *s3Backend) putMultipart(ctx context.Context, key string, source *os.File, size int64) (err error) {
	bucket := aws.String(s.bucket)
	object := aws.String(key)
	created, err := s.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: bucket, Key: object, ContentType: aws.String("application/octet-stream"),
	})
	if err != nil {
		return err
	}
	if created.UploadId == nil || *created.UploadId == "" {
		return errors.New("S3 did not return a multipart upload ID")
	}
	upload := created.UploadId
	committed := false
	defer func() {
		if committed {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, abortErr := s.client.AbortMultipartUpload(cleanup, &s3.AbortMultipartUploadInput{
			Bucket: bucket, Key: object, UploadId: upload,
		})
		if abortErr != nil && s3Status(abortErr) != http.StatusNotFound {
			err = fmt.Errorf("abort incomplete S3 upload after %v: %w", err, abortErr)
		}
	}()

	parts := make([]types.CompletedPart, 0, (size+uploadPartBytes-1)/uploadPartBytes)
	for offset := int64(0); offset < size; offset += uploadPartBytes {
		n := min(uploadPartBytes, size-offset)
		number := aws.Int32(int32(len(parts) + 1))
		part, err := s.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: bucket, Key: object, UploadId: upload, PartNumber: number,
			ContentLength: aws.Int64(n), Body: io.NewSectionReader(source, offset, n),
		})
		if err != nil {
			return err
		}
		if part.ETag == nil || *part.ETag == "" {
			return errors.New("S3 did not return a part ETag")
		}
		parts = append(parts, types.CompletedPart{ETag: part.ETag, PartNumber: number})
	}
	_, err = s.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: bucket, Key: object, UploadId: upload,
		IfNoneMatch:     aws.String("*"),
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	if err != nil {
		return s3WriteResult(err)
	}
	committed = true
	return nil
}

func (s *s3Backend) open(ctx context.Context, key string) (io.ReadCloser, error) {
	response, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(key),
	})
	if s3Status(err) == http.StatusNotFound {
		var api smithy.APIError
		if !errors.As(err, &api) || api.ErrorCode() != "NoSuchBucket" {
			return nil, ErrNotFound
		}
	}
	if err != nil {
		return nil, err
	}
	return response.Body, nil
}

func s3WriteResult(err error) error {
	// CompleteMultipartUpload may encode a failed completion in a 200
	// response body. The SDK decodes those into the service API error.
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "PreconditionFailed", "ConditionalRequestConflict":
			return &writeConflict{cause: err}
		}
	}
	switch s3Status(err) {
	case http.StatusPreconditionFailed, http.StatusConflict:
		return &writeConflict{cause: err}
	default:
		return err
	}
}

func s3Status(err error) int {
	var response *smithyhttp.ResponseError
	if errors.As(err, &response) {
		return response.HTTPStatusCode()
	}
	return 0
}
