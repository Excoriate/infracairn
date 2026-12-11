package contracts

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

func (a analysis) input(block *hcl.Block) (Input, error) {
	fields := []string{"type", "description", "default", "nullable", "sensitive", "ephemeral", "const", "deprecated"}
	content, err := selectContent(block.Body, fields, "validation")
	if err != nil {
		return Input{}, err
	}
	if !hclsyntax.ValidIdentifier(block.Labels[0]) {
		return Input{}, invalid(block.DefRange, "invalid variable name")
	}
	attrs := content.Attributes
	input := Input{
		Name: block.Labels[0], Source: source(block.DefRange), Type: Type{Kind: "any"}, Required: attrs["default"] == nil,
	}
	if input.Nullable, err = boolAttribute(attrs, "nullable", true); err != nil {
		return Input{}, err
	}
	if input.Sensitive, err = boolAttribute(attrs, "sensitive", false); err != nil {
		return Input{}, err
	}
	if input.Ephemeral, err = boolAttribute(attrs, "ephemeral", false); err != nil {
		return Input{}, err
	}
	if input.Constant, err = boolAttribute(attrs, "const", false); err != nil {
		return Input{}, err
	}
	if input.Description, err = stringAttribute(attrs, "description"); err != nil {
		return Input{}, err
	}
	if input.Deprecated, err = stringAttribute(attrs, "deprecated"); err != nil {
		return Input{}, err
	}
	hide := input.Sensitive || input.Ephemeral
	if attr := attrs["type"]; attr != nil {
		keyword := hcl.ExprAsKeyword(attr.Expr)
		if keyword == "list" || keyword == "map" {
			input.Type = Type{Kind: keyword, Element: &Type{Kind: "any"}}
		} else if input.Type, err = parseType(attr.Expr, hide); err != nil {
			return Input{}, err
		}
	}
	mode := safeLiteral
	if hide {
		mode = redact
	}
	input.Default = a.attribute(attrs, "default", mode)
	if input.Validations, err = a.rules(content.Blocks, hide); err != nil {
		return Input{}, err
	}
	return input, nil
}

func (a analysis) output(block *hcl.Block) (Output, error) {
	fields := []string{"description", "sensitive", "ephemeral", "deprecated", "type", "value"}
	content, err := selectContent(block.Body, fields, "precondition")
	if err != nil {
		return Output{}, err
	}
	if !hclsyntax.ValidIdentifier(block.Labels[0]) {
		return Output{}, invalid(block.DefRange, "invalid output name")
	}
	attrs := content.Attributes
	out := Output{Name: block.Labels[0], Source: source(block.DefRange), TypeEvidence: Unknown}
	if out.Description, err = stringAttribute(attrs, "description"); err != nil {
		return Output{}, err
	}
	if out.Deprecated, err = stringAttribute(attrs, "deprecated"); err != nil {
		return Output{}, err
	}
	if out.Sensitive, err = boolAttribute(attrs, "sensitive", false); err != nil {
		return Output{}, err
	}
	if out.Ephemeral, err = boolAttribute(attrs, "ephemeral", false); err != nil {
		return Output{}, err
	}
	hide := out.Sensitive || out.Ephemeral
	if attr := attrs["type"]; attr != nil {
		t, err := parseType(attr.Expr, hide)
		if err != nil {
			return Output{}, err
		}
		out.Type = &t
		out.TypeEvidence = Declared
	}
	attr := attrs["value"]
	if attr == nil {
		return Output{}, invalid(block.DefRange, "output requires a value expression")
	}
	mode := referencesOnly
	if hide {
		mode = redact
	}
	out.Value = a.describe(attr.Expr, mode)
	if out.Type == nil {
		if value, ok := staticValue(attr.Expr); ok && !value.IsNull() && !hide {
			t := typeTree(value.Type(), nil, source(attr.Range), false)
			out.Type = &t
			out.TypeEvidence = Inferred
		}
	}
	if out.Preconditions, err = a.rules(content.Blocks, hide); err != nil {
		return Output{}, err
	}
	return out, nil
}

func (a analysis) rules(blocks hcl.Blocks, hide bool) ([]Rule, error) {
	var rules []Rule
	mode := sourceText
	if hide {
		mode = redact
	}
	for _, block := range blocks {
		content, err := selectContent(block.Body, []string{"condition", "error_message"})
		if err != nil {
			return nil, err
		}
		if content.Attributes["condition"] == nil || content.Attributes["error_message"] == nil {
			return nil, invalid(block.DefRange, "rule requires a condition and error message")
		}
		rules = append(rules, Rule{
			Source: source(block.DefRange), Condition: a.attribute(content.Attributes, "condition", mode),
			Message: a.attribute(content.Attributes, "error_message", mode),
		})
	}
	return rules, nil
}

func providerConfiguration(block *hcl.Block) (ProviderConfiguration, error) {
	body, err := selectContent(block.Body, []string{"alias"})
	if err != nil {
		return ProviderConfiguration{}, err
	}
	alias, err := stringAttribute(body.Attributes, "alias")
	if err != nil {
		return ProviderConfiguration{}, err
	}
	return ProviderConfiguration{block.Labels[0], alias, source(block.DefRange)}, nil
}

func (a analysis) terraform(contract *Contract, block *hcl.Block) error {
	content, err := selectContent(block.Body, []string{"required_version"}, "required_providers")
	if err != nil {
		return err
	}
	if requiredVersion := a.attribute(content.Attributes, "required_version", safeLiteral); requiredVersion != nil {
		contract.EngineRequirements = append(contract.EngineRequirements, EngineRequirement{requiredVersion})
	}
	for _, requirements := range content.Blocks {
		attrs, diagnostics := requirements.Body.JustAttributes()
		if diagnostics.HasErrors() {
			return diagnosticError(diagnostics)
		}
		for name, attr := range attrs {
			if name == "//" {
				continue
			}
			provider, err := a.provider(name, attr)
			if err != nil {
				return err
			}
			contract.Providers = append(contract.Providers, provider)
		}
	}
	return nil
}

func (a analysis) provider(name string, attr *hcl.Attribute) (Provider, error) {
	provider := Provider{Name: name, Source: source(attr.Range), Address: "hashicorp/" + name, AddressEvidence: Inferred}
	if _, ok := staticString(attr.Expr); ok {
		provider.Version = a.describe(attr.Expr, safeLiteral)
	} else {
		entries, diagnostics := hcl.ExprMap(attr.Expr)
		if diagnostics.HasErrors() {
			return Provider{}, invalid(attr.Range, "provider requirement must be a static object or version string")
		}
		seen := map[string]bool{}
		for _, entry := range entries {
			key, ok := staticString(entry.Key)
			if !ok {
				return Provider{}, invalid(entry.Key.Range(), "invalid provider requirement field")
			}
			if seen[key] {
				return Provider{}, invalid(entry.Key.Range(), "duplicate provider requirement field")
			}
			seen[key] = true
			switch key {
			case "source":
				value, ok := staticString(entry.Value)
				if !ok || !providerAddress(value) {
					return Provider{}, invalid(entry.Value.Range(), "provider source must be a static address")
				}
				provider.Address = value
				provider.AddressEvidence = Declared
			case "version":
				provider.Version = a.describe(entry.Value, safeLiteral)
			case "configuration_aliases":
				aliases, diagnostics := hcl.ExprList(entry.Value)
				if diagnostics.HasErrors() {
					return Provider{}, invalid(entry.Value.Range(), "provider aliases must be a list of static names")
				}
				for _, expr := range aliases {
					ref, err := describeTraversal(expr)
					if err != nil {
						return Provider{}, err
					}
					provider.Aliases = append(provider.Aliases, ref)
				}
			}
		}
	}
	if strings.Count(provider.Address, "/") == 1 {
		provider.TerraformAddress = "registry.terraform.io/" + provider.Address
		provider.OpenTofuAddress = "registry.opentofu.org/" + provider.Address
	} else {
		provider.TerraformAddress = provider.Address
		provider.OpenTofuAddress = provider.Address
	}
	return provider, nil
}

func providerAddress(value string) bool {
	segments := strings.Split(value, "/")
	if len(segments) != 2 && len(segments) != 3 {
		return false
	}
	for _, segment := range segments {
		if segment == "" || strings.ContainsAny(segment, "@?#:\\ ") {
			return false
		}
	}
	return true
}
