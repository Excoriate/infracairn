package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Excoriate/infracairn/internal/blob"
)

const storageProbeContent = "InfraCairn storage readiness v1\n"

func runtimeStorageConfig(data, staging string) (blob.Config, error) {
	connection, err := envSecret("INFRACAIRN_AZURE_CONNECTION_STRING")
	return blob.Config{
		Backend: env("INFRACAIRN_STORAGE", "filesystem"), Directory: env("INFRACAIRN_OBJECT_DIR", filepath.Join(data, "objects")),
		SpoolDirectory: staging, S3Bucket: os.Getenv("INFRACAIRN_S3_BUCKET"), S3Region: os.Getenv("INFRACAIRN_S3_REGION"),
		S3Endpoint: os.Getenv("INFRACAIRN_S3_ENDPOINT"), S3UsePathStyle: envBool("INFRACAIRN_S3_USE_PATH_STYLE"),
		AzureContainer: os.Getenv("INFRACAIRN_AZURE_CONTAINER"), AzureEndpoint: os.Getenv("INFRACAIRN_AZURE_ENDPOINT"),
		AzureConnectionString: connection,
	}, err
}

type storageFile struct {
	Backend                   string `json:"backend"`
	Directory                 string `json:"directory,omitempty"`
	Bucket                    string `json:"bucket,omitempty"`
	Region                    string `json:"region,omitempty"`
	Endpoint                  string `json:"endpoint,omitempty"`
	UsePathStyle              bool   `json:"use_path_style,omitempty"`
	Container                 string `json:"container,omitempty"`
	AzureConnectionStringFile string `json:"connection_string_file,omitempty"`
}

func loadStorageConfig(file, staging string) (blob.Config, error) {
	var spec storageFile
	if err := readJSONFile(file, &spec); err != nil {
		return blob.Config{}, bundleUsage("Provide a valid JSON storage configuration.")
	}
	cfg := blob.Config{Backend: spec.Backend, SpoolDirectory: staging}
	switch spec.Backend {
	case "filesystem":
		if !filepath.IsAbs(spec.Directory) || spec.Bucket != "" || spec.Region != "" || spec.Endpoint != "" ||
			spec.UsePathStyle || spec.Container != "" || spec.AzureConnectionStringFile != "" {
			return cfg, bundleUsage("A filesystem configuration requires an absolute object directory.")
		}
		cfg.Directory = spec.Directory
	case "s3":
		if spec.Bucket == "" || spec.Region == "" || spec.Directory != "" || spec.Container != "" || spec.AzureConnectionStringFile != "" {
			return cfg, bundleUsage("An S3 configuration requires a bucket and explicit region.")
		}
		cfg.S3Bucket, cfg.S3Region, cfg.S3Endpoint, cfg.S3UsePathStyle = spec.Bucket, spec.Region, spec.Endpoint, spec.UsePathStyle
	case "azure":
		if spec.Container == "" || (spec.Endpoint == "") == (spec.AzureConnectionStringFile == "") ||
			spec.Directory != "" || spec.Bucket != "" || spec.Region != "" || spec.UsePathStyle {
			return cfg, bundleUsage("An Azure configuration requires a container and either its endpoint or a connection-string file.")
		}
		cfg.AzureContainer, cfg.AzureEndpoint = spec.Container, spec.Endpoint
		if spec.AzureConnectionStringFile != "" {
			key, err := openRegularBundleFile(spec.AzureConnectionStringFile)
			if err != nil {
				return cfg, bundleUsage("Open the Azure connection string from a private regular file.")
			}
			defer key.Close()
			info, err := key.Stat()
			if err != nil || info.Mode().Perm()&0o077 != 0 {
				return cfg, bundleUsage("Protect the Azure connection string with owner-only permissions.")
			}
			secret, err := io.ReadAll(io.LimitReader(key, (64<<10)+1))
			if err != nil || len(secret) > 64<<10 {
				return cfg, errors.New("cannot read the connection string within its size limit")
			}
			cfg.AzureConnectionString = strings.TrimSpace(string(secret))
		}
	default:
		return cfg, bundleUsage("Choose filesystem, s3 or azure as the backend.")
	}
	return cfg, nil
}
