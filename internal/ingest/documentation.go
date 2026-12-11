package ingest

import (
	"context"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	moduleDocumentationSchemaVersion = 1
	maxDocumentationEntries          = 24
	maxDocumentationFiles            = 24
	maxDocumentationTextBytes        = 16 << 10
)

// ModuleDocumentation describes the selected module root in one exact archive.
type ModuleDocumentation struct {
	SchemaVersion int                   `json:"schema_version"`
	ModuleSubdir  string                `json:"module_subdir,omitempty"`
	Readme        *DocumentationText    `json:"readme,omitempty"`
	Changelog     *DocumentationText    `json:"changelog,omitempty"`
	Files         []string              `json:"files"`
	Examples      []DocumentationEntry  `json:"examples"`
	Submodules    []DocumentationEntry  `json:"submodules"`
	Coverage      DocumentationCoverage `json:"coverage"`
}

type DocumentationText struct {
	Path      string `json:"path"`
	Format    string `json:"format"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

type DocumentationEntry struct {
	Path             string             `json:"path"`
	HasConfiguration bool               `json:"has_configuration"`
	Files            []string           `json:"files"`
	Readme           *DocumentationText `json:"readme,omitempty"`
	FilesTruncated   bool               `json:"files_truncated"`
}

type DocumentationCoverage struct {
	ExamplesTruncated   bool `json:"examples_truncated"`
	SubmodulesTruncated bool `json:"submodules_truncated"`
	FilesTruncated      bool `json:"files_truncated"`
	TextOmitted         bool `json:"text_omitted"`
}

type documentationCandidate struct {
	DocumentationEntry
	readmeRank int
}

type documentationGroup struct {
	entries   map[string]*documentationCandidate
	truncated bool
}

// ReadModuleDocumentation inspects a verified, regular archive from the
// selected release. It reads Markdown or plain text previews, returns
// configuration filenames only, and leaves release metadata untouched.
func ReadModuleDocumentation(ctx context.Context, input Input, filename, subdir string) (ModuleDocumentation, error) {
	if err := ctx.Err(); err != nil {
		return ModuleDocumentation{}, err
	}
	if input.Size <= 0 || input.Size > maxModuleInputBytes {
		return ModuleDocumentation{}, invalid("module archive exceeds the documentation size limit")
	}
	if subdir != "" {
		name, err := cleanArchiveName(subdir, true)
		if err != nil || len(subdir) > 400 || name != subdir || subdir == "." {
			return ModuleDocumentation{}, invalid("invalid module documentation subdirectory")
		}
	}
	var (
		root          documentationCandidate
		examples      = documentationGroup{entries: map[string]*documentationCandidate{}}
		submodules    = documentationGroup{entries: map[string]*documentationCandidate{}}
		changelog     *DocumentationText
		bestChangelog int
		textOmitted   bool
	)
	readText := func(member archiveMember, body io.Reader, relative string) (*DocumentationText, error) {
		text, err := documentationText(member, body, relative)
		if err == nil && text == nil {
			textOmitted = true
		}
		return text, err
	}
	visit := func(member archiveMember, body io.Reader) error {
		relative := member.name
		if subdir != "" {
			var withinRoot bool
			relative, withinRoot = strings.CutPrefix(relative, subdir+"/")
			if !withinRoot {
				return nil
			}
		}
		dir, filename := path.Dir(relative), path.Base(relative)
		isConfiguration := !strings.HasPrefix(filename, ".") && !strings.HasPrefix(filename, "#") &&
			(strings.HasSuffix(filename, ".tf") || strings.HasSuffix(filename, ".tf.json"))
		if dir == "." && isConfiguration {
			root.HasConfiguration = true
		}
		if !documentationPathAllowed(relative) {
			return nil
		}
		readme, change := readmeRank(filename), changelogRank(filename)
		var current *documentationCandidate
		switch {
		case dir == "." && change > 0:
			root.Files = append(root.Files, relative)
			if change <= bestChangelog {
				return nil
			}
			text, err := readText(member, body, relative)
			if err == nil && text != nil {
				changelog, bestChangelog = text, change
			}
			return err
		case !isConfiguration && readme == 0:
			return nil
		case dir == ".":
			current = &root
		case dir == "examples" || strings.HasPrefix(dir, "examples/"):
			current = examples.candidate(dir)
		case dir == "modules" || strings.HasPrefix(dir, "modules/"):
			current = submodules.candidate(dir)
		}
		if current == nil {
			return nil
		}
		current.Files = append(current.Files, relative)
		current.HasConfiguration = current.HasConfiguration || isConfiguration
		if readme <= current.readmeRank {
			return nil
		}
		text, err := readText(member, body, relative)
		if err == nil && text != nil {
			current.Readme, current.readmeRank = text, readme
		}
		return err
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
		return ModuleDocumentation{}, err
	}
	if !root.HasConfiguration {
		return ModuleDocumentation{}, invalid("documentation module root has no Terraform configuration")
	}
	root.finishFiles()
	return ModuleDocumentation{
		SchemaVersion: moduleDocumentationSchemaVersion,
		ModuleSubdir:  subdir,
		Readme:        root.Readme,
		Changelog:     changelog,
		Files:         root.Files,
		Examples:      examples.finish(),
		Submodules:    submodules.finish(),
		Coverage: DocumentationCoverage{
			ExamplesTruncated: examples.truncated, SubmodulesTruncated: submodules.truncated,
			FilesTruncated: root.FilesTruncated, TextOmitted: textOmitted,
		},
	}, nil
}

func documentationPathAllowed(relative string) bool {
	for part := range strings.SplitSeq(relative, "/") {
		if strings.HasPrefix(part, ".") || strings.HasPrefix(part, "#") ||
			strings.ContainsFunc(part, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) {
			return false
		}
	}
	return true
}

func changelogRank(filename string) int {
	filename = strings.ToLower(filename)
	extension := path.Ext(filename)
	rank := readmeRank("readme" + extension)
	if rank == 0 {
		return 0
	}
	stem := strings.TrimSuffix(filename, extension)
	switch stem {
	case "changelog":
		return 8 + rank
	case "changes":
		return 4 + rank
	case "history":
		return rank
	default:
		return 0
	}
}

func documentationText(member archiveMember, body io.Reader, relative string) (*DocumentationText, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxDocumentationTextBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read module documentation: %w", ErrInvalid, err)
	}
	truncated := member.size > maxDocumentationTextBytes
	if len(data) > maxDocumentationTextBytes {
		end := maxDocumentationTextBytes
		for end > maxDocumentationTextBytes-utf8.UTFMax && !utf8.RuneStart(data[end]) {
			end--
		}
		data = data[:end]
	}
	text := string(data)
	if !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t'
	}) {
		return nil, nil
	}
	format := "text"
	switch strings.ToLower(path.Ext(relative)) {
	case ".md", ".markdown":
		format = "markdown"
	}
	return &DocumentationText{Path: relative, Format: format, Text: text, Truncated: truncated}, nil
}

func (g *documentationGroup) candidate(dir string) *documentationCandidate {
	if existing := g.entries[dir]; existing != nil {
		return existing
	}
	if len(g.entries) == maxDocumentationEntries {
		g.truncated = true
		last := ""
		for existing := range g.entries {
			last = max(last, existing)
		}
		// Once a directory is past the lexical cutoff it cannot become
		// eligible later. We can discard it without keeping its doc bodies.
		if dir > last {
			return nil
		}
		delete(g.entries, last)
	}
	found := &documentationCandidate{DocumentationEntry: DocumentationEntry{Path: dir}}
	g.entries[dir] = found
	return found
}

func (g documentationGroup) finish() []DocumentationEntry {
	out := make([]DocumentationEntry, 0, len(g.entries))
	for _, entry := range g.entries {
		entry.finishFiles()
		out = append(out, entry.DocumentationEntry)
	}
	slices.SortFunc(out, func(a, b DocumentationEntry) int { return strings.Compare(a.Path, b.Path) })
	return out
}

func (c *documentationCandidate) finishFiles() {
	slices.Sort(c.Files)
	if c.Files == nil {
		c.Files = []string{}
	}
	if len(c.Files) > maxDocumentationFiles {
		c.Files = c.Files[:maxDocumentationFiles]
		c.FilesTruncated = true
	}
}
