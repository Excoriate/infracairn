// Package contracts describes the source-level interface of a Terraform or
// OpenTofu module. Analysis never executes modules, providers, or functions.
package contracts

import (
	"encoding/json"
	"errors"
)

const SchemaVersion = 1

const (
	MaxFiles           = 256
	MaxFileBytes       = 2 << 20
	MaxModuleBytes     = 16 << 20
	maxExpressionBytes = 16 << 10
)

var (
	ErrNoConfiguration      = errors.New("no module-root configuration files")
	ErrAnalysisLimit        = errors.New("module contract analysis limit exceeded")
	ErrInvalidPath          = errors.New("invalid module-relative path")
	ErrUnsupportedOverride  = errors.New("Terraform override files require engine-specific analysis")
	ErrInvalidConfiguration = errors.New("configuration cannot produce a static contract")
)

type Evidence string

const (
	Declared Evidence = "declared"
	Inferred Evidence = "inferred"
	Unknown  Evidence = "unknown"
	Redacted Evidence = "redacted"
)

type Source struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	EndLine   int    `json:"end_line"`
	EndColumn int    `json:"end_column"`
}

type Reference struct {
	Address string `json:"address"`
	Source  Source `json:"source"`
}

type Use struct {
	Consumer  string    `json:"consumer"`
	Reference Reference `json:"reference"`
}

// Expression is display-safe source evidence, never a proof of runtime behavior.
// Literal is canonical JSON when the static expression admits that representation.
type Expression struct {
	Evidence   Evidence        `json:"evidence"`
	Source     Source          `json:"source"`
	Literal    json.RawMessage `json:"literal,omitempty"`
	Text       string          `json:"text,omitempty"`
	References []Reference     `json:"references,omitempty"`
}

// Type retains Terraform's optionality and nested defaults, which are lost when
// converting directly from cty.Type to its primitive JSON representation.
type Type struct {
	Kind       string      `json:"kind"`
	Element    *Type       `json:"element,omitempty"`
	Elements   []Type      `json:"elements,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
}

type Attribute struct {
	Name     string      `json:"name"`
	Type     Type        `json:"type"`
	Optional bool        `json:"optional"`
	Default  *Expression `json:"default,omitempty"`
}

type Rule struct {
	Source    Source      `json:"source"`
	Condition *Expression `json:"condition,omitempty"`
	Message   *Expression `json:"message,omitempty"`
}

type Input struct {
	Name        string      `json:"name"`
	Source      Source      `json:"source"`
	Type        Type        `json:"type"`
	Description string      `json:"description,omitempty"`
	Required    bool        `json:"required"`
	Nullable    bool        `json:"nullable"`
	Sensitive   bool        `json:"sensitive"`
	Ephemeral   bool        `json:"ephemeral"`
	Constant    bool        `json:"constant"`
	Deprecated  string      `json:"deprecated,omitempty"`
	Default     *Expression `json:"default,omitempty"`
	Validations []Rule      `json:"validations,omitempty"`
	Uses        []Use       `json:"uses,omitempty"`
}

type Output struct {
	Name          string      `json:"name"`
	Source        Source      `json:"source"`
	Type          *Type       `json:"type,omitempty"`
	TypeEvidence  Evidence    `json:"type_evidence"`
	Description   string      `json:"description,omitempty"`
	Sensitive     bool        `json:"sensitive"`
	Ephemeral     bool        `json:"ephemeral"`
	Deprecated    string      `json:"deprecated,omitempty"`
	Value         *Expression `json:"value,omitempty"`
	Preconditions []Rule      `json:"preconditions,omitempty"`
}

type EngineRequirement struct {
	Constraint *Expression `json:"constraint"`
}

type Provider struct {
	Name             string      `json:"name"`
	Source           Source      `json:"source"`
	Address          string      `json:"address,omitempty"`
	AddressEvidence  Evidence    `json:"address_evidence"`
	TerraformAddress string      `json:"terraform_address,omitempty"`
	OpenTofuAddress  string      `json:"opentofu_address,omitempty"`
	Version          *Expression `json:"version,omitempty"`
	Aliases          []Reference `json:"aliases,omitempty"`
}

type ProviderConfiguration struct {
	Name   string `json:"name"`
	Alias  string `json:"alias,omitempty"`
	Source Source `json:"source"`
}

type ModuleCall struct {
	Name      string            `json:"name"`
	Source    Source            `json:"source"`
	Address   *Expression       `json:"address,omitempty"`
	Version   *Expression       `json:"version,omitempty"`
	Count     *Expression       `json:"count,omitempty"`
	ForEach   *Expression       `json:"for_each,omitempty"`
	Providers []ProviderBinding `json:"providers,omitempty"`
}

type ProviderBinding struct {
	Local  Reference `json:"local"`
	Parent Reference `json:"parent"`
}

type Resource struct {
	Address  string      `json:"address"`
	Mode     string      `json:"mode"`
	Type     string      `json:"type"`
	Name     string      `json:"name"`
	Source   Source      `json:"source"`
	Provider *Reference  `json:"provider,omitempty"`
	Count    *Expression `json:"count,omitempty"`
	ForEach  *Expression `json:"for_each,omitempty"`
}

type StateMove struct {
	Source Source    `json:"source"`
	From   Reference `json:"from"`
	To     Reference `json:"to"`
}

type Indicator struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Source  Source `json:"source"`
}

type Coverage struct {
	Scope       string   `json:"scope"`
	Files       []string `json:"files"`
	Limitations []string `json:"limitations"`
}

type Contract struct {
	SchemaVersion          int                     `json:"schema_version"`
	Inputs                 []Input                 `json:"inputs"`
	Outputs                []Output                `json:"outputs"`
	EngineRequirements     []EngineRequirement     `json:"engine_requirements"`
	Providers              []Provider              `json:"providers"`
	ProviderConfigurations []ProviderConfiguration `json:"provider_configurations"`
	ModuleCalls            []ModuleCall            `json:"module_calls"`
	Resources              []Resource              `json:"resources"`
	Moves                  []StateMove             `json:"moves"`
	Indicators             []Indicator             `json:"indicators"`
	Coverage               Coverage                `json:"coverage"`
}
