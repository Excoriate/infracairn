package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestModuleDocumentationUsesExactSelectedRoot(t *testing.T) {
	const root = "repo/network/"
	entries := []testMember{
		{"README.md", "wrong archive root docs", 0o644},
		{"repo/network-v2/CHANGELOG.md", "# Future release", 0o644},
		{root + "main.tf", `locals { private_source = "SOURCE_BODY_MUST_NOT_BE_RETURNED" }`, 0o644},
		{root + "README.txt", "fallback text", 0o644},
		{root + "README.md", "# Module version 1.0.0", 0o644},
		{root + "CHANGELOG.md", "## 1.0.0\n\n- Added network outputs", 0o644},
		{root + "HISTORY.md", "less preferred history", 0o644},
		{root + "terraform.tfvars", "unsafe variable values", 0o644},
		{root + "terraform.tfstate", "unrelated state body", 0o644},
		{root + "local-key.pem", "private key shaped fixture", 0o644},
		{root + "examples/minimal/main.tf", `output "hello" { value = "EXAMPLE_CODE_BODY" }`, 0o644},
		{root + "examples/minimal/README", "Minimal usage", 0o644},
		{root + "examples/minimal/local.tfvars.json", "hidden config values", 0o644},
		{root + "examples/.private/main.tf", "hidden path", 0o644},
		{root + "examples/guides/basic/README.md", "# Configuration guide", 0o644},
		{root + "modules/network/main.tf.json", "{}", 0o644},
		{root + "modules/network/README.markdown", "# Child interface", 0o644},
		{root + "scratch/main.tf", "not a conventional example or child", 0o644},
	}
	var baseline ModuleDocumentation
	for _, spec := range []struct {
		filename string
		write    func(*testing.T, ...testMember) []byte
	}{
		{"module.zip", makeZIP},
		{"module.tar.gz", makeTarGzip},
	} {
		t.Run(spec.filename, func(t *testing.T) {
			ordered := slices.Clone(entries)
			if spec.filename == "module.tar.gz" {
				slices.Reverse(ordered)
			}
			manifest, files := moduleFixture(t, spec.filename, spec.write(t, ordered...))
			manifest.ModuleSubdir = strings.TrimSuffix(root, "/")
			store := localStore(t)
			before, err := Prepare(t.Context(), manifest, files, store)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadModuleDocumentation(t.Context(), files[spec.filename], spec.filename, manifest.ModuleSubdir)
			if err != nil {
				t.Fatal(err)
			}
			if got.SchemaVersion != 1 || got.ModuleSubdir != manifest.ModuleSubdir || got.Readme == nil ||
				got.Readme.Path != "README.md" || got.Readme.Text != before.Readme || got.Readme.Format != "markdown" {
				t.Fatalf("incorrect root documentation: %+v", got)
			}
			if got.Changelog == nil || got.Changelog.Path != "CHANGELOG.md" ||
				got.Changelog.Text != "## 1.0.0\n\n- Added network outputs" || got.Changelog.Format != "markdown" {
				t.Fatalf("incorrect versioned changelog: %+v", got.Changelog)
			}
			if !slices.Equal(got.Files, []string{"CHANGELOG.md", "HISTORY.md", "README.md", "README.txt", "main.tf"}) {
				t.Fatalf("unexpected root file inventory: %v", got.Files)
			}
			if len(got.Examples) != 2 || got.Examples[0].Path != "examples/guides/basic" ||
				got.Examples[0].HasConfiguration || got.Examples[1].Path != "examples/minimal" ||
				!got.Examples[1].HasConfiguration || got.Examples[1].Readme == nil ||
				got.Examples[1].Readme.Format != "text" || got.Examples[1].Readme.Path != "examples/minimal/README" ||
				!slices.Equal(got.Examples[1].Files, []string{"examples/minimal/README", "examples/minimal/main.tf"}) {
				t.Fatalf("unexpected examples: %+v", got.Examples)
			}
			if len(got.Submodules) != 1 || got.Submodules[0].Path != "modules/network" ||
				!got.Submodules[0].HasConfiguration || got.Submodules[0].Readme == nil ||
				got.Submodules[0].Readme.Text != "# Child interface" {
				t.Fatalf("unexpected submodules: %+v", got.Submodules)
			}
			wire, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, hidden := range []string{"SOURCE_BODY_MUST_NOT_BE_RETURNED", "EXAMPLE_CODE_BODY", "Future release",
				"wrong archive root", "tfvars", ".tfstate", ".pem", ".private", "scratch"} {
				if bytes.Contains(wire, []byte(hidden)) {
					t.Errorf("documentation projection exposed %q", hidden)
				}
			}
			after, err := Prepare(t.Context(), manifest, files, store)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("reading docs changed admitted release metadata: %v", err)
			}
			if baseline.SchemaVersion == 0 {
				baseline = got
			} else if !reflect.DeepEqual(baseline, got) {
				t.Fatal("documentation changes with archive kind or member order")
			}
		})
	}
}

func TestModuleDocumentationScopesResponseAndTruncatesValidUTF8(t *testing.T) {
	entries := []testMember{
		{"main.tf", "", 0o644},
		{"CHANGELOG.md", strings.Repeat("a", maxDocumentationTextBytes-1) + "🙂 after the limit", 0o644},
		{"examples/000/README.md", "\x00invalid preview", 0o644},
		{"examples/000/README.txt", "A valid text fallback", 0o644},
	}
	for i := maxDocumentationEntries; i >= 0; i-- {
		for _, prefix := range []string{"examples", "modules"} {
			name := fmt.Sprintf("%s/%03d/main.tf", prefix, i)
			entries = append(entries, testMember{name, "", 0o644})
		}
	}
	for i := maxDocumentationFiles; i >= 0; i-- {
		for _, prefix := range []string{"", "examples/000/"} {
			name := fmt.Sprintf("%s%03d.tf", prefix, i)
			entries = append(entries, testMember{name, "", 0o644})
		}
	}
	doc, err := fixtureDocumentation(t, "", entries...)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Coverage.ExamplesTruncated || !doc.Coverage.SubmodulesTruncated || !doc.Coverage.FilesTruncated ||
		!doc.Coverage.TextOmitted || len(doc.Examples) != maxDocumentationEntries ||
		len(doc.Submodules) != maxDocumentationEntries || len(doc.Files) != maxDocumentationFiles {
		t.Fatalf("wrong coverage at inventory limits: %+v", doc.Coverage)
	}
	if got := doc.Changelog; got == nil || !got.Truncated || !utf8.ValidString(got.Text) || len(got.Text) != maxDocumentationTextBytes-1 {
		t.Fatalf("changelog cut did not preserve the UTF-8 preview")
	}
	first := doc.Examples[0]
	if first.Path != "examples/000" || !first.FilesTruncated || len(first.Files) != maxDocumentationFiles ||
		first.Readme == nil || first.Readme.Text != "A valid text fallback" ||
		doc.Examples[len(doc.Examples)-1].Path != fmt.Sprintf("examples/%03d", maxDocumentationEntries-1) ||
		doc.Submodules[len(doc.Submodules)-1].Path != fmt.Sprintf("modules/%03d", maxDocumentationEntries-1) {
		t.Fatalf("document cap did not retain the expected lexical inventory: %+v", first)
	}
}

func TestModuleDocumentationRejectsInvalidOrUnselectedArchive(t *testing.T) {
	for _, spec := range []struct {
		name, subdir string
		extra        testMember
	}{
		{"path traversal outside selected root", "child", testMember{"../escape.md", "ignored contents", 0o644}},
		{"symlink outside selected root", "child", testMember{"unselected-link", "child/README.md", fs.ModeSymlink | 0o777}},
		{"conflicting duplicate case", "child", testMember{"child/readme.md", "duplicate metadata", 0o644}},
		{"noncanonical selector", "child/./", testMember{"other.txt", "ignored contents", 0o644}},
		{"selector has no direct configuration", "different", testMember{"different/examples/demo/main.tf", "", 0o644}},
	} {
		t.Run(spec.name, func(t *testing.T) {
			got, err := fixtureDocumentation(t, spec.subdir,
				testMember{"child/main.tf", "", 0o644}, testMember{"child/README.md", "expected root", 0o644}, spec.extra)
			if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(got, ModuleDocumentation{}) {
				t.Fatalf("invalid input exposed partial documentation: %+v, %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadModuleDocumentation(ctx, Input{}, "module.zip", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("did not stop after cancellation: %v", err)
	}
}

func TestModuleDocumentationReportsEmptyCollections(t *testing.T) {
	doc, err := fixtureDocumentation(t, "", testMember{"main.tf", "", 0o644})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(doc)
	if err != nil || !bytes.Contains(encoded, []byte(`"examples":[],"submodules":[]`)) ||
		doc.Readme != nil || doc.Changelog != nil {
		t.Fatalf("unexpected missing documentation result: %s (%v)", encoded, err)
	}
}

func TestModuleDocumentationChecksUnselectedArchiveBodies(t *testing.T) {
	const filename = "module.zip"
	outside := []byte("unchanged archive body outside the documentation scope")
	content := makeZIP(t, testMember{"package/main.tf", "", 0o644},
		testMember{"package/README.md", "Looks like valid documentation", 0o644},
		testMember{"outside.bin", string(outside), 0o644})
	at := bytes.Index(content, outside)
	if at < 0 {
		t.Fatal("fixture member body is missing")
	}
	content[at] ^= 0x01
	files := map[string]Input{}
	stage(t, filename, content, files)
	got, err := ReadModuleDocumentation(t.Context(), files[filename], filename, "package")
	if !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(got, ModuleDocumentation{}) {
		t.Fatalf("read returned documentation for an archive with a failed ZIP checksum: %+v, %v", got, err)
	}
}

func fixtureDocumentation(t *testing.T, subdir string, entries ...testMember) (ModuleDocumentation, error) {
	t.Helper()
	const filename = "module.zip"
	files := map[string]Input{}
	stage(t, filename, makeZIP(t, entries...), files)
	return ReadModuleDocumentation(t.Context(), files[filename], filename, subdir)
}
