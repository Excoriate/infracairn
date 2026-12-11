// Package providerschema projects bounded Terraform and OpenTofu CLI schema
// documents. It neither installs nor invokes provider executables.
package providerschema

import (
	"encoding/json"
	"errors"
)

const (
	MaxSchemaBytes      = 32 << 20
	MaxSubmissionBytes  = MaxSchemaBytes + (64 << 10)
	ProjectionVersion   = 1
	maxJSONDepth        = 128
	maxDocumentTokens   = 5_000_000
	maxCollectionValues = 250_000
	maxProjectionValues = 750_000
	maxTypeDepth        = 32
	maxSchemaDepth      = 32
	maxDifferences      = 10_000
)

var (
	ErrInvalid       = errors.New("invalid or unsupported provider schema")
	ErrBinding       = errors.New("provider schema does not match the admitted archive")
	ErrScopeMismatch = errors.New("provider schema comparison requires the same source, platform and engine version")
)

// Submission carries a publisher-supplied CLI observation. Authentication and
// persistence belong to its caller.
type Submission struct {
	Source        string          `json:"source"`
	OS            string          `json:"os"`
	Arch          string          `json:"arch"`
	ArchiveSHA256 string          `json:"archive_sha256"`
	Engine        string          `json:"engine"`
	EngineVersion string          `json:"engine_version"`
	Schema        json.RawMessage `json:"schema"`
}

// Projection retains the admitted archive identity and understood static
// interface. A nil section means that the submitted document did not declare it.
type Projection struct {
	ProjectionVersion   int                `json:"projection_version"`
	ReleaseID           string             `json:"release_id"`
	Version             string             `json:"version"`
	Source              string             `json:"source"`
	OS                  string             `json:"os"`
	Arch                string             `json:"arch"`
	ArchiveSHA256       string             `json:"archive_sha256"`
	Engine              string             `json:"engine"`
	EngineVersion       string             `json:"engine_version"`
	FormatVersion       string             `json:"format_version"`
	SchemaSHA256        string             `json:"schema_sha256"`
	Provider            *Schema            `json:"provider"`
	Resources           map[string]*Schema `json:"resource_schemas"`
	DataSources         map[string]*Schema `json:"data_source_schemas"`
	EphemeralResources  map[string]*Schema `json:"ephemeral_resource_schemas"`
	UnprojectedSections []string           `json:"unprojected_sections,omitempty"`
}

type Schema struct {
	Version *int64 `json:"version,omitempty"`
	Block   *Block `json:"block,omitempty"`
}

type Block struct {
	Attrs              map[string]*Attribute   `json:"attributes,omitempty"`
	Blocks             map[string]*NestedBlock `json:"block_types,omitempty"`
	Description        string                  `json:"description,omitempty"`
	DescriptionKind    string                  `json:"description_kind,omitempty"`
	Deprecated         *bool                   `json:"deprecated,omitempty"`
	DeprecationMessage string                  `json:"deprecation_message,omitempty"`
}

type NestedBlock struct {
	Mode string `json:"nesting_mode"`
	Min  *int64 `json:"min_items,omitempty"`
	Max  *int64 `json:"max_items,omitempty"`
	Body *Block `json:"block,omitempty"`
}

type NestedType struct {
	Mode  string                `json:"nesting_mode"`
	Attrs map[string]*Attribute `json:"attributes,omitempty"`
}

type Attribute struct {
	Type               *Type       `json:"type,omitempty"`
	Nested             *NestedType `json:"nested_type,omitempty"`
	Description        string      `json:"description,omitempty"`
	DescriptionKind    string      `json:"description_kind,omitempty"`
	Deprecated         *bool       `json:"deprecated,omitempty"`
	DeprecationMessage string      `json:"deprecation_message,omitempty"`
	Required           *bool       `json:"required,omitempty"`
	Optional           *bool       `json:"optional,omitempty"`
	Computed           *bool       `json:"computed,omitempty"`
	Sensitive          *bool       `json:"sensitive,omitempty"`
	WriteOnly          *bool       `json:"write_only,omitempty"`
}

// Type expresses supported Terraform type algebra. Kind "unknown" means the
// engine emitted an unrecognized type constructor.
type Type struct {
	Kind     string           `json:"kind"`
	Element  *Type            `json:"element,omitempty"`
	Fields   map[string]*Type `json:"fields,omitempty"`
	Tuple    []*Type          `json:"tuple,omitempty"`
	Optional []string         `json:"optional_fields,omitempty"`
}

type Change struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type Comparison struct {
	BeforeReleaseID string   `json:"before_release_id"`
	AfterReleaseID  string   `json:"after_release_id"`
	Source          string   `json:"source"`
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	Engine          string   `json:"engine"`
	EngineVersion   string   `json:"engine_version"`
	Changes         []Change `json:"changes"`
	UnknownSections []string `json:"unknown_sections"`
	Truncated       bool     `json:"truncated"`
}
