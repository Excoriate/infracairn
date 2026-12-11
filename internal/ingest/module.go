package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/Excoriate/infracairn/internal/contracts"
)

const maxReadmeBytes = 1 << 20

func inspectModule(ctx context.Context, input Input, filename, subdir string) (string, json.RawMessage, error) {
	if input.Size > maxModuleInputBytes {
		return "", nil, invalid("module archive exceeds the upload size limit")
	}
	if subdir == "" {
		subdir = "."
	}
	files := make(map[string][]byte)
	configBytes := 0
	readme := ""
	bestRank := 0
	visit := func(member archiveMember, body io.Reader) error {
		if path.Dir(member.name) != subdir {
			return nil
		}
		name := path.Base(member.name)
		if rank := readmeRank(name); rank > bestRank {
			if member.size > maxReadmeBytes {
				return invalid("module README exceeds the size limit")
			}
			data, err := io.ReadAll(body)
			if err != nil {
				return fmt.Errorf("%w: read module documentation: %w", ErrInvalid, err)
			}
			if !utf8.Valid(data) {
				return invalid("module README is not UTF-8")
			}
			readme = string(data)
			bestRank = rank
		}
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "#") ||
			!strings.HasSuffix(name, ".tf") && !strings.HasSuffix(name, ".tf.json") {
			return nil
		}
		if member.size > contracts.MaxFileBytes || len(files) >= contracts.MaxFiles ||
			configBytes+int(member.size) > contracts.MaxModuleBytes {
			return invalid("module configuration exceeds the analysis limits")
		}
		data, err := io.ReadAll(body)
		if err != nil {
			return fmt.Errorf("%w: read module configuration: %w", ErrInvalid, err)
		}
		files[name] = data
		configBytes += len(data)
		return nil
	}
	var err error
	switch {
	case strings.HasSuffix(filename, ".zip"):
		err = inspectZIP(ctx, input, maxModuleExpandedBytes, visit)
	case strings.HasSuffix(filename, ".tar.gz"):
		err = inspectTarGzip(ctx, input, visit)
	default:
		err = invalid("unsupported module archive format")
	}
	if err != nil {
		return "", nil, err
	}
	contract, err := contracts.Analyze(files)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	metadata, err := json.Marshal(contract)
	if err != nil {
		return "", nil, fmt.Errorf("encode module contract: %w", err)
	}
	return readme, metadata, nil
}

func readmeRank(name string) int {
	switch strings.ToLower(name) {
	case "readme.md":
		return 4
	case "readme.markdown":
		return 3
	case "readme.txt":
		return 2
	case "readme":
		return 1
	default:
		return 0
	}
}
