package contracts

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

type analysis struct {
	files map[string][]byte
	uses  map[string][]Use
}

var rootSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: "variable", LabelNames: []string{"name"}},
	{Type: "output", LabelNames: []string{"name"}},
	{Type: "module", LabelNames: []string{"name"}},
	{Type: "provider", LabelNames: []string{"name"}},
	{Type: "resource", LabelNames: []string{"type", "name"}},
	{Type: "data", LabelNames: []string{"type", "name"}},
	{Type: "ephemeral", LabelNames: []string{"type", "name"}},
	{Type: "terraform"},
	{Type: "locals"},
	{Type: "moved"},
	{Type: "removed"},
	{Type: "import"},
}}

// Analyze parses module-root .tf and .tf.json from the supplied module-relative
// files. The caller owns extraction and artifact identity. No file is opened by
// this function, and a parse failure returns no partial facts.
func Analyze(files map[string][]byte) (Contract, error) {
	names, err := configFiles(files)
	if err != nil {
		return Contract{}, err
	}
	result := newContract(names)
	a := analysis{files: files, uses: make(map[string][]Use)}
	parser := hclparse.NewParser()
	for _, name := range names {
		parse := parser.ParseHCL
		if strings.HasSuffix(name, ".tf.json") {
			parse = parser.ParseJSON
		}
		file, diagnostics := parse(files[name], name)
		if diagnostics.HasErrors() {
			return Contract{}, diagnosticError(diagnostics)
		}
		content, _, diagnostics := file.Body.PartialContent(rootSchema)
		if diagnostics.HasErrors() {
			return Contract{}, diagnosticError(diagnostics)
		}
		for _, block := range content.Blocks {
			if err := a.readBlock(&result, block); err != nil {
				return Contract{}, err
			}
		}
	}
	if err := finalize(&result, a.uses); err != nil {
		return Contract{}, err
	}
	return result, nil
}

func configFiles(files map[string][]byte) ([]string, error) {
	var names []string
	var bytes int
	for file, data := range files {
		if !utf8.ValidString(file) || strings.Contains(file, "\\") || strings.ContainsFunc(file, unicode.IsControl) ||
			path.IsAbs(file) || path.Clean(file) != file || file == "." || file == ".." || strings.HasPrefix(file, "../") {
			return nil, ErrInvalidPath
		}
		if strings.Contains(file, "/") || strings.HasPrefix(file, ".") || strings.HasPrefix(file, "#") ||
			(!strings.HasSuffix(file, ".tf") && !strings.HasSuffix(file, ".tf.json")) {
			continue
		}
		if file == "override.tf" || file == "override.tf.json" || strings.HasSuffix(file, "_override.tf") ||
			strings.HasSuffix(file, "_override.tf.json") {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedOverride, file)
		}
		bytes += len(data)
		if len(names) >= MaxFiles || len(data) > MaxFileBytes || bytes > MaxModuleBytes {
			return nil, ErrAnalysisLimit
		}
		names = append(names, file)
	}
	if len(names) == 0 {
		return nil, ErrNoConfiguration
	}
	sort.Strings(names)
	return names, nil
}

func newContract(files []string) Contract {
	return Contract{
		SchemaVersion: SchemaVersion, Inputs: []Input{}, Outputs: []Output{}, EngineRequirements: []EngineRequirement{},
		Providers: []Provider{}, ProviderConfigurations: []ProviderConfiguration{}, ModuleCalls: []ModuleCall{},
		Resources: []Resource{}, Moves: []StateMove{}, Indicators: []Indicator{},
		Coverage: Coverage{
			Scope: "module_root_static",
			Files: files,
			Limitations: []string{
				"Nested module sources and optional scopes require separate resolution.",
				"Dynamic evaluation, provider schemas, engine validation, and deployment behavior require separate evidence.",
				"Provider addresses describe declarations and default origins. Package selection requires separate evidence.",
				"Unknown and redacted expressions do not support an equality or compatibility conclusion.",
			},
		},
	}
}

func (a analysis) readBlock(contract *Contract, block *hcl.Block) error {
	switch block.Type {
	case "variable":
		input, err := a.input(block)
		if err != nil {
			return err
		}
		contract.Inputs = append(contract.Inputs, input)
	case "output":
		output, err := a.output(block)
		if err != nil {
			return err
		}
		contract.Outputs = append(contract.Outputs, output)
		a.collectUses(block.Body, "output."+output.Name)
	case "module":
		module, err := a.module(block)
		if err != nil {
			return err
		}
		contract.ModuleCalls = append(contract.ModuleCalls, module)
		a.collectUses(block.Body, "module."+module.Name)
	case "provider":
		config, err := providerConfiguration(block)
		if err != nil {
			return err
		}
		contract.ProviderConfigurations = append(contract.ProviderConfigurations, config)
		consumer := "provider." + config.Name
		if config.Alias != "" {
			consumer += "." + config.Alias
		}
		a.collectUses(block.Body, consumer)
	case "resource", "data", "ephemeral":
		resource, indicators, err := a.resource(block)
		if err != nil {
			return err
		}
		contract.Resources = append(contract.Resources, resource)
		contract.Indicators = append(contract.Indicators, indicators...)
		a.collectUses(block.Body, resource.Address)
	case "terraform":
		return a.terraform(contract, block)
	case "moved":
		move, err := parseMove(block)
		if err != nil {
			return err
		}
		contract.Moves = append(contract.Moves, move)
	case "removed", "import":
		contract.Indicators = append(contract.Indicators, Indicator{Kind: block.Type + "_block", Subject: block.Type, Source: source(block.DefRange)})
	case "locals":
		a.collectUses(block.Body, "locals")
	}
	return nil
}

func finalize(result *Contract, uses map[string][]Use) error {
	if err := sortUnique(result.Inputs, func(i Input) string { return i.Name }, "variable"); err != nil {
		return err
	}
	if err := sortUnique(result.Outputs, func(o Output) string { return o.Name }, "output"); err != nil {
		return err
	}
	if err := sortUnique(result.Providers, func(p Provider) string { return p.Name }, "required provider"); err != nil {
		return err
	}
	if err := sortUnique(result.ProviderConfigurations, func(p ProviderConfiguration) string { return p.Name + "." + p.Alias }, "provider configuration"); err != nil {
		return err
	}
	if err := sortUnique(result.ModuleCalls, func(m ModuleCall) string { return m.Name }, "module"); err != nil {
		return err
	}
	if err := sortUnique(result.Resources, func(r Resource) string { return r.Address }, "resource"); err != nil {
		return err
	}
	if err := sortUnique(result.Moves, func(m StateMove) string { return m.From.Address }, "move source"); err != nil {
		return err
	}
	for i := range result.Inputs {
		inputUses := uses[result.Inputs[i].Name]
		sort.Slice(inputUses, func(i, j int) bool {
			return useLess(inputUses[i], inputUses[j])
		})
		result.Inputs[i].Uses = inputUses
	}
	sort.Slice(result.Indicators, func(i, j int) bool {
		a, b := result.Indicators[i], result.Indicators[j]
		return a.Kind+" "+a.Subject < b.Kind+" "+b.Subject
	})
	return nil
}

func sortUnique[T any](items []T, key func(T) string, description string) error {
	sort.Slice(items, func(i, j int) bool { return key(items[i]) < key(items[j]) })
	for i := 1; i < len(items); i++ {
		if key(items[i-1]) == key(items[i]) {
			return fmt.Errorf("%w: duplicate %s declaration", ErrInvalidConfiguration, description)
		}
	}
	return nil
}

func useLess(a, b Use) bool {
	if a.Consumer != b.Consumer {
		return a.Consumer < b.Consumer
	}
	return sourceLess(a.Reference.Source, b.Reference.Source)
}

func sourceLess(a, b Source) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.Column < b.Column
}

func invalid(r hcl.Range, problem string) error {
	return fmt.Errorf("%w: %s at %s", ErrInvalidConfiguration, problem, r.String())
}

func diagnosticError(diagnostics hcl.Diagnostics) error {
	// HCL diagnostics can contain source snippets and values. Publish the exact
	// position and a stable error category, rather than passing their details out.
	for _, diagnostic := range diagnostics {
		if diagnostic.Severity == hcl.DiagError && diagnostic.Subject != nil {
			return invalid(*diagnostic.Subject, "invalid syntax or declaration shape")
		}
	}
	return ErrInvalidConfiguration
}

func selectContent(body hcl.Body, fields []string, blocks ...string) (*hcl.BodyContent, error) {
	schema := &hcl.BodySchema{}
	for _, field := range fields {
		schema.Attributes = append(schema.Attributes, hcl.AttributeSchema{Name: field})
	}
	for _, block := range blocks {
		schema.Blocks = append(schema.Blocks, hcl.BlockHeaderSchema{Type: block})
	}
	content, _, diagnostics := body.PartialContent(schema)
	if diagnostics.HasErrors() {
		return nil, diagnosticError(diagnostics)
	}
	return content, nil
}

func (a analysis) collectUses(body hcl.Body, consumer string) {
	if native, ok := body.(*hclsyntax.Body); ok {
		for _, attr := range native.Attributes {
			a.collectExpressionUses(attr.Expr, consumer)
		}
		for _, block := range native.Blocks {
			a.collectUses(block.Body, consumer)
		}
		return
	}
	attrs, _ := body.JustAttributes()
	for name, attr := range attrs {
		if name != "//" {
			a.collectExpressionUses(attr.Expr, consumer)
		}
	}
}

func (a analysis) collectExpressionUses(expr hcl.Expression, consumer string) {
	for _, ref := range references(expr) {
		segments := strings.SplitN(ref.Address, ".", 3)
		if len(segments) >= 2 && segments[0] == "var" {
			name, _, _ := strings.Cut(segments[1], "[")
			a.uses[name] = append(a.uses[name], Use{Consumer: consumer, Reference: ref})
		}
	}
}
