package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const (
	maxManifest = 1 << 20
	maxArtifact = 64 << 30
)

var (
	artifactName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,159}$`)
	semver       = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

type coordinate struct {
	kind, origin, namespace, name, system, version string
}

type upload struct {
	name string
	hash string
	size int64
	file *os.File
}

func publish(ctx context.Context, args []string) (invocation, *failure) {
	s := recognizer("publish")
	path := s.String("manifest", "", "")
	dir := s.String("artifact-dir", "", "")
	if err := s.Parse(args); err != nil || len(s.Args()) != 0 || *path == "" {
		return invocation{}, usage("Usage: infracairn publish --manifest <file> [--artifact-dir <directory>]")
	}
	document, err := readRegular(*path, maxManifest, false)
	if err != nil {
		return invocation{}, usage("Cannot read the manifest as a regular JSON file up to 1 MiB.")
	}
	value, err := decodeJSON(bytes.NewReader(document))
	manifest, isObject := value.(map[string]any)
	if err != nil || !isObject {
		return invocation{}, usage("Manifest must be a single JSON object.")
	}
	address := readCoordinate(manifest)
	if !validAddress(address.kind, address.namespace, address.name, address.system, address.origin) || !validVersion(address.version) {
		return invocation{}, usage("Manifest requires a valid kind, namespace, package, and exact semantic version.")
	}
	artifacts, ok := artifactSpecs(manifest)
	if !ok {
		return invocation{}, usage("Manifest must name one module archive or a provider platform matrix with checksums and signature.")
	}

	artifactDir := *dir
	if artifactDir == "" {
		artifactDir = filepath.Dir(*path)
	}
	root, err := os.OpenRoot(artifactDir)
	if err != nil {
		return invocation{}, usage("Cannot open the artifact directory.")
	}
	defer root.Close()

	files := make([]upload, 0, len(artifacts))
	closeFiles := func() {
		for _, file := range files {
			_ = file.file.Close()
		}
	}
	used := make(map[string]bool, len(artifacts))
	for _, spec := range artifacts {
		name, _ := spec["filename"].(string)
		if !artifactName.MatchString(name) || used[name] {
			closeFiles()
			return invocation{}, usage("Artifact filenames must be portable basenames and unique in the manifest.")
		}
		used[name] = true
		file, err := inspectArtifact(ctx, root, name)
		if err != nil {
			closeFiles()
			if ctx.Err() != nil {
				return invocation{}, &failure{Code: "inspection_interrupted", Message: "Local artifact inspection was interrupted before upload.", exit: ExitUnavailable}
			}
			return invocation{}, usage("Cannot inspect all artifacts. Check for missing files, links, or invalid file sizes in the artifact directory.")
		}
		files = append(files, file)
		if !hasExpectedDigest(spec, file) {
			closeFiles()
			return invocation{}, usage("An artifact differs from its manifest digest or size.")
		}
		spec["sha256"], spec["size"] = file.hash, file.size
	}
	document, err = json.Marshal(manifest)
	if err != nil {
		closeFiles()
		return invocation{}, usage("Cannot encode the resolved manifest.")
	}

	// Start only after local validation. Pipe backpressure avoids a second
	// on-disk copy of large provider packages.
	reader, writer := io.Pipe()
	form := multipart.NewWriter(writer)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer closeFiles()
		err := writeMultipart(ctx, form, document, files)
		_ = writer.CloseWithError(err)
	}()
	id := address.id()
	return invocation{
		method: http.MethodPost, path: "/api/v1/releases", body: reader,
		mediaType: form.FormDataContentType(), recovery: releaseRecovery(id),
		close: func() {
			_ = reader.Close()
			<-done
		},
		validate: func(v any) bool {
			if !releaseResult(id)(v) {
				return false
			}
			got := v.(map[string]any)["manifest"].(map[string]any)
			return readCoordinate(got) == address && matchesUploadedAssets(got, files)
		},
	}, nil
}

func readCoordinate(object map[string]any) coordinate {
	str := func(key string) string {
		s, _ := object[key].(string)
		return s
	}
	return coordinate{str("kind"), str("origin"), str("namespace"), str("name"), str("system"), str("version")}
}

func (c coordinate) id() string {
	key := strings.Join([]string{c.kind, c.origin, c.namespace, c.name, c.system, c.version}, "/")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func validVersion(version string) bool {
	if len(version) > 64 || !semver.MatchString(version) {
		return false
	}
	_, prerelease, ok := strings.Cut(version, "-")
	if !ok {
		return true
	}
	for _, part := range strings.Split(prerelease, ".") {
		if len(part) > 1 && part[0] == '0' && strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			return false
		}
	}
	return true
}

func artifactSpecs(manifest map[string]any) ([]map[string]any, bool) {
	archive, hasArchive := manifest["archive"].(map[string]any)
	if manifest["kind"] == "module" {
		return []map[string]any{archive}, hasArchive
	}
	platforms, hasPlatforms := manifest["platforms"].([]any)
	checksums, hasChecksums := manifest["checksums"].(map[string]any)
	signature, hasSignature := manifest["signature"].(map[string]any)
	if hasArchive || !hasPlatforms || len(platforms) == 0 || len(platforms) > 64 || !hasChecksums || !hasSignature {
		return nil, false
	}
	artifacts := []map[string]any{checksums, signature}
	for _, p := range platforms {
		platform, ok := p.(map[string]any)
		if !ok {
			return nil, false
		}
		archive, ok := platform["archive"].(map[string]any)
		if !ok {
			return nil, false
		}
		artifacts = append(artifacts, archive)
	}
	return artifacts, true
}

func inspectArtifact(ctx context.Context, root *os.Root, name string) (upload, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return upload{}, errors.New("artifact must be a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return upload{}, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, before) || info.Size() <= 0 || info.Size() > maxArtifact {
		_ = file.Close()
		return upload{}, errors.New("artifact changed or has invalid size")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(contextReader{ctx, file}, info.Size()+1))
	if err != nil || n != info.Size() {
		_ = file.Close()
		return upload{}, errors.New("cannot hash file at its observed size")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return upload{}, err
	}
	return upload{name: name, hash: hex.EncodeToString(h.Sum(nil)), size: n, file: file}, nil
}

func readRegular(path string, limit int64, private bool) ([]byte, error) {
	acceptable := func(info os.FileInfo) bool {
		return info.Mode().IsRegular() && (!private || runtime.GOOS == "windows" || info.Mode().Perm()&0o077 == 0)
	}
	before, err := os.Lstat(path)
	if err != nil || !acceptable(before) {
		return nil, errors.New("invalid file permissions or type")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !acceptable(info) || !os.SameFile(info, before) || info.Size() > limit {
		return nil, errors.New("invalid file or size")
	}
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read file within its limit")
	}
	return b, nil
}

func hasExpectedDigest(object map[string]any, file upload) bool {
	if raw, present := object["sha256"]; present && raw != file.hash {
		return false
	}
	if raw, present := object["size"]; present {
		size, ok := raw.(json.Number)
		if !ok {
			return false
		}
		n, err := size.Int64()
		if err != nil || n != file.size {
			return false
		}
	}
	return true
}

func matchesUploadedAssets(manifest map[string]any, files []upload) bool {
	assets, ok := artifactSpecs(manifest)
	if !ok || len(assets) != len(files) {
		return false
	}
	expected := make(map[string]upload, len(files))
	for _, file := range files {
		expected[file.name] = file
	}
	for _, asset := range assets {
		name, _ := asset["filename"].(string)
		file, ok := expected[name]
		if !ok || asset["sha256"] != file.hash || asset["size"] == nil || !hasExpectedDigest(asset, file) {
			return false
		}
		delete(expected, name)
	}
	return true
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

func writeMultipart(ctx context.Context, form *multipart.Writer, manifest []byte, files []upload) error {
	if err := form.WriteField("manifest", string(manifest)); err != nil {
		return err
	}
	for _, file := range files {
		part, err := form.CreateFormFile("artifact", file.name)
		if err != nil {
			return err
		}
		if _, err := io.CopyN(part, contextReader{ctx, file.file}, file.size); err != nil {
			return err
		}
	}
	return form.Close()
}
