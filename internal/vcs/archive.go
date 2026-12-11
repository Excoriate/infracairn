package vcs

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
	"github.com/Excoriate/infracairn/internal/ingest"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/zclconf/go-cty/cty"
)

const (
	maxRepositoryZIP   = 128 << 20
	maxSelectedBytes   = 112 << 20
	maxSourceEntries   = 32768
	maxSourceDirectory = 16 << 20
)

var (
	errArchiveInvalid = errors.New("github_invalid_module_archive")
	errModuleMissing  = errors.New("github_module_path_missing")
	errModuleEscape   = errors.New("github_module_depends_on_parent")
)

type checkContext struct {
	context.Context
	reader io.Reader
}

func (r checkContext) Read(p []byte) (int, error) {
	if err := r.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func downloadZIP(ctx context.Context, dir string, source io.Reader) (string, error) {
	name := filepath.Join(dir, "repository.zip")
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, io.LimitReader(checkContext{ctx, source}, maxRepositoryZIP+1))
	if err := errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	if n == 0 || n > maxRepositoryZIP {
		return "", errArchiveInvalid
	}
	return name, nil
}

type selectedFile struct {
	name string
	file *zip.File
}

func moduleFiles(archive *zip.Reader, modulePath string) ([]selectedFile, error) {
	seen := map[string]bool{}
	total := uint64(0)
	selected := []selectedFile{}
	wrapper := ""
	rootModule := false
	for _, file := range archive.File {
		name := strings.TrimSuffix(file.Name, "/")
		if name == "" || !filepath.IsLocal(name) || strings.ContainsAny(name, "\\:\x00") || path.Clean(name) != name {
			return nil, errArchiveInvalid
		}
		root, repoPath, nested := strings.Cut(name, "/")
		if wrapper == "" {
			wrapper = root
		}
		if wrapper != root {
			return nil, errArchiveInvalid
		}
		if !nested {
			if file.FileInfo().IsDir() {
				continue
			}
			return nil, errArchiveInvalid
		}
		moduleName := repoPath
		if modulePath != "." {
			var matched bool
			moduleName, matched = strings.CutPrefix(repoPath, modulePath+"/")
			if !matched {
				continue
			}
		}
		if file.FileInfo().IsDir() {
			continue
		}
		key := strings.ToLower(moduleName)
		if !file.Mode().IsRegular() || seen[key] || len(moduleName) > 400 ||
			file.UncompressedSize64 > maxSelectedBytes-total {
			return nil, errArchiveInvalid
		}
		total += file.UncompressedSize64
		seen[key] = true
		if path.Dir(moduleName) == "." && isTerraform(moduleName) {
			rootModule = true
		}
		selected = append(selected, selectedFile{moduleName, file})
	}
	if !rootModule {
		return nil, errModuleMissing
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].name < selected[j].name })
	return selected, nil
}

func isTerraform(name string) bool {
	base := path.Base(name)
	return !strings.HasPrefix(base, ".") && !strings.HasPrefix(base, "#") &&
		(strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tf.json"))
}

func checkModuleSources(name string, data []byte) error {
	parser := hclparse.NewParser()
	var file *hcl.File
	var diagnostic hcl.Diagnostics
	if strings.HasSuffix(name, ".tf.json") {
		file, diagnostic = parser.ParseJSON(data, name)
	} else {
		file, diagnostic = parser.ParseHCL(data, name)
	}
	if diagnostic.HasErrors() {
		return errArchiveInvalid
	}
	modules := &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "module", LabelNames: []string{"name"}}}}
	content, _, diagnostic := file.Body.PartialContent(modules)
	if diagnostic.HasErrors() {
		return errArchiveInvalid
	}
	for _, module := range content.Blocks {
		source := &hcl.BodySchema{Attributes: []hcl.AttributeSchema{{Name: "source", Required: true}}}
		call, _, diagnostic := module.Body.PartialContent(source)
		if diagnostic.HasErrors() {
			return errArchiveInvalid
		}
		value, diagnostic := call.Attributes["source"].Expr.Value(nil)
		if diagnostic.HasErrors() || !value.IsKnown() || value.IsNull() || value.Type() != cty.String {
			return errArchiveInvalid
		}
		url := value.AsString()
		drivePath := len(url) > 2 && url[1] == ':' && (url[2] == '/' || url[2] == '\\')
		if path.IsAbs(url) || filepath.IsAbs(url) || drivePath || strings.HasPrefix(url, ".\\") || strings.HasPrefix(url, "..\\") {
			return errModuleEscape
		}
		if strings.HasPrefix(url, "./") || strings.HasPrefix(url, "../") {
			if strings.Contains(url, "\\") {
				return errModuleEscape
			}
			name := path.Join(path.Dir(name), url)
			if name == ".." || strings.HasPrefix(name, "../") {
				return errModuleEscape
			}
		}
	}
	return nil
}

func writeMember(ctx context.Context, out *zip.Writer, selected selectedFile) error {
	file, err := selected.file.Open()
	if err != nil {
		return errArchiveInvalid
	}
	defer file.Close()
	header := &zip.FileHeader{Name: selected.name, Method: zip.Store}
	mode := os.FileMode(0644)
	if selected.file.Mode()&0111 != 0 {
		mode = 0755
	}
	header.SetMode(mode)
	body, err := out.CreateHeader(header)
	if err != nil {
		return err
	}
	reader := checkContext{ctx, file}
	if isTerraform(selected.name) {
		data, err := io.ReadAll(io.LimitReader(reader, contracts.MaxFileBytes+1))
		if err != nil || len(data) > contracts.MaxFileBytes || uint64(len(data)) != selected.file.UncompressedSize64 {
			return errArchiveInvalid
		}
		if err := checkModuleSources(selected.name, data); err != nil {
			return err
		}
		_, err = body.Write(data)
		return err
	}
	n, err := io.Copy(body, io.LimitReader(reader, int64(selected.file.UncompressedSize64)+1))
	if err == nil && uint64(n) != selected.file.UncompressedSize64 {
		return errArchiveInvalid
	}
	return err
}

func packModule(ctx context.Context, dir, repoArchive, modulePath string) (catalog.Artifact, ingest.Input, error) {
	source, err := os.Open(repoArchive)
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	archive, err := ingest.OpenCheckedZIP(source, info.Size(), maxSourceEntries, maxSourceDirectory)
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, errArchiveInvalid
	}
	files, err := moduleFiles(archive, modulePath)
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	name := filepath.Join(dir, moduleArchive)
	file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	defer file.Close()
	hash := sha256.New()
	out := zip.NewWriter(io.MultiWriter(file, hash))
	for _, member := range files {
		if err := writeMember(ctx, out, member); err != nil {
			return catalog.Artifact{}, ingest.Input{}, err
		}
	}
	if err := out.Close(); err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	info, err = file.Stat()
	if err != nil {
		return catalog.Artifact{}, ingest.Input{}, err
	}
	return catalog.Artifact{Filename: moduleArchive, SHA256: hex.EncodeToString(hash.Sum(nil)), Size: info.Size()},
		ingest.Input{Path: name, Size: info.Size()}, nil
}
