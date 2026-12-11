package contracts

import (
	"net/url"
	"strings"

	"github.com/hashicorp/hcl/v2"
)

func (a analysis) module(block *hcl.Block) (ModuleCall, error) {
	content, err := selectContent(block.Body, []string{"source", "version", "count", "for_each", "providers"})
	if err != nil {
		return ModuleCall{}, err
	}
	attrs := content.Attributes
	if attrs["source"] == nil {
		return ModuleCall{}, invalid(block.DefRange, "module call requires source")
	}
	result := ModuleCall{
		Name: block.Labels[0], Source: source(block.DefRange),
		Version: a.attribute(attrs, "version", safeLiteral), Count: a.attribute(attrs, "count", safeLiteral),
		ForEach: a.attribute(attrs, "for_each", referencesOnly),
	}
	if value, ok := staticString(attrs["source"].Expr); ok && sourceMayContainCredentials(value) {
		result.Address = a.describe(attrs["source"].Expr, redact)
	} else {
		result.Address = a.describe(attrs["source"].Expr, safeLiteral)
	}
	if attr := attrs["providers"]; attr != nil {
		pairs, diagnostics := hcl.ExprMap(attr.Expr)
		if diagnostics.HasErrors() {
			return ModuleCall{}, invalid(attr.Range, "providers must map static configuration names")
		}
		for _, pair := range pairs {
			local, err := describeTraversal(pair.Key)
			if err != nil {
				return ModuleCall{}, err
			}
			parent, err := describeTraversal(pair.Value)
			if err != nil {
				return ModuleCall{}, err
			}
			result.Providers = append(result.Providers, ProviderBinding{Local: local, Parent: parent})
		}
	}
	return result, nil
}

func sourceMayContainCredentials(value string) bool {
	ref := value
	if prefix, tail, found := strings.Cut(ref, "::"); found && !strings.Contains(prefix, "/") {
		ref = tail
	}
	parsed, err := url.Parse(ref)
	if err != nil || parsed.User != nil || parsed.Fragment != "" {
		return true
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return true
	}
	for key := range query {
		switch key {
		case "ref", "depth", "archive":
		default:
			return true
		}
	}
	return false
}

func (a analysis) resource(block *hcl.Block) (Resource, []Indicator, error) {
	content, err := selectContent(block.Body, []string{"provider", "count", "for_each"})
	if err != nil {
		return Resource{}, nil, err
	}
	mode := "managed"
	prefix := ""
	if block.Type != "resource" {
		mode = block.Type
		prefix = block.Type + "."
	}
	result := Resource{
		Address: prefix + block.Labels[0] + "." + block.Labels[1], Mode: mode,
		Type: block.Labels[0], Name: block.Labels[1], Source: source(block.DefRange),
		Count: a.attribute(content.Attributes, "count", safeLiteral), ForEach: a.attribute(content.Attributes, "for_each", referencesOnly),
	}
	if attr := content.Attributes["provider"]; attr != nil {
		ref, err := describeTraversal(attr.Expr)
		if err != nil {
			return Resource{}, nil, err
		}
		result.Provider = &ref
	}

	var indicators []Indicator
	if result.Mode == "data" && result.Type == "external" {
		indicators = append(indicators, Indicator{"external_data_source", result.Address, result.Source})
	}
	provisioners, _, diagnostics := block.Body.PartialContent(&hcl.BodySchema{
		Blocks: []hcl.BlockHeaderSchema{{Type: "provisioner", LabelNames: []string{"type"}}},
	})
	if diagnostics.HasErrors() {
		return Resource{}, nil, diagnosticError(diagnostics)
	}
	for _, provisioner := range provisioners.Blocks {
		if provisioner.Labels[0] == "local-exec" || provisioner.Labels[0] == "remote-exec" {
			indicators = append(indicators, Indicator{provisioner.Labels[0] + "_provisioner", result.Address, source(provisioner.DefRange)})
		}
	}
	return result, indicators, nil
}

func parseMove(block *hcl.Block) (StateMove, error) {
	content, err := selectContent(block.Body, []string{"from", "to"})
	if err != nil {
		return StateMove{}, err
	}
	from, to := content.Attributes["from"], content.Attributes["to"]
	if from == nil || to == nil {
		return StateMove{}, invalid(block.DefRange, "state move requires from and to addresses")
	}
	fromRef, err := describeTraversal(from.Expr)
	if err != nil {
		return StateMove{}, err
	}
	toRef, err := describeTraversal(to.Expr)
	if err != nil {
		return StateMove{}, err
	}
	return StateMove{Source: source(block.DefRange), From: fromRef, To: toRef}, nil
}
