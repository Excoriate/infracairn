package vcs

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
)

// Binding authorizes a particular installation and repository to stage one module.
type Binding struct {
	InstallationID int64  `json:"installation_id"`
	RepositoryID   int64  `json:"repository_id"`
	Repository     string `json:"repository"`
	TagPrefix      string `json:"tag_prefix"`
	ModulePath     string `json:"module_path"`
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	System         string `json:"system"`
}

var repoName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)
var pathToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
var tagSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
var deliveryID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var emptySHA = strings.Repeat("0", 40)

const moduleArchive = "module.zip"

func (b Binding) address() catalog.Address {
	return catalog.Address{Kind: catalog.Module, Namespace: b.Namespace, Name: b.Name, System: b.System}
}

func (b Binding) version(tag string) (string, bool) {
	v, matched := strings.CutPrefix(tag, b.TagPrefix)
	if !matched {
		return "", false
	}
	m := catalog.Manifest{
		Address: b.address(), Version: v,
		Archive: &catalog.Artifact{Filename: moduleArchive, SHA256: strings.Repeat("0", 64), Size: 1},
	}
	return v, m.Validate() == nil
}

func (b Binding) key() string {
	bytes, _ := json.Marshal(b)
	return catalog.Digest(bytes)
}

func validateBindings(bindings []Binding) error {
	if len(bindings) == 0 || len(bindings) > 256 {
		return errors.New("configure between 1 and 256 GitHub App module bindings")
	}
	destinations := make(map[string]bool)
	for _, b := range bindings {
		repo := strings.SplitN(b.Repository, "/", 2)
		if b.InstallationID <= 0 || b.RepositoryID <= 0 || !repoName.MatchString(b.Repository) ||
			repo[1] == "." || repo[1] == ".." ||
			len(b.TagPrefix) > 120 || !cleanPath(strings.TrimRight(b.TagPrefix, "/")) ||
			strings.HasSuffix(b.TagPrefix, "//") ||
			b.ModulePath != "." && (len(b.ModulePath) > 400 || !cleanPath(b.ModulePath)) ||
			b.address().Validate() != nil {
			return errors.New("invalid GitHub App module binding")
		}
		if destinations[b.address().Key()] {
			return errors.New("duplicate GitHub App destination module")
		}
		destinations[b.address().Key()] = true
	}
	return nil
}

func cleanPath(input string) bool {
	return input != "" && pathToken.MatchString(input) && path.Clean(input) == input &&
		!strings.Contains(input, "..") && !strings.Contains(input, "//")
}

// LoadBindings reads the operator-owned JSON array of module bindings.
func LoadBindings(file string) ([]Binding, error) {
	info, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<10 {
		return nil, errors.New("GitHub App bindings must be a regular JSON file up to 256 KiB")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, (256<<10)+1))
	d.DisallowUnknownFields()
	var bindings []Binding
	if err := d.Decode(&bindings); err != nil {
		return nil, errors.New("invalid GitHub App bindings JSON")
	}
	if !errors.Is(d.Decode(new(any)), io.EOF) {
		return nil, errors.New("expected one GitHub App bindings array")
	}
	return bindings, validateBindings(bindings)
}
