package contracts

import (
	"fmt"
	"sort"
	"strings"
)

type Severity string

const (
	Breaking Severity = "breaking"
	Review   Severity = "review"
	Additive Severity = "additive"
)

// Change reports an observable source-level change. Breaking means the
// declaration breaks a possible caller, not that any specific stack was tested.
type Change struct {
	Kind        string   `json:"kind"`
	Severity    Severity `json:"severity"`
	Subject     string   `json:"subject"`
	Message     string   `json:"message"`
	Before      *Source  `json:"before,omitempty"`
	After       *Source  `json:"after,omitempty"`
	BeforeValue string   `json:"before_value,omitempty"`
	AfterValue  string   `json:"after_value,omitempty"`
}

// Diff compares contracts from Analyze or from the same wire schema. An empty
// result means no supported changes were detected. Consumers must also display
// the contracts' Coverage and preserve unknown evidence.
func Diff(before, after Contract) []Change {
	var diff changeSet
	if before.SchemaVersion != SchemaVersion || after.SchemaVersion != SchemaVersion {
		diff.add("coverage.schema", Review, "contract", "Compare contracts using the same supported analysis schema.", nil, nil)
		return diff
	}
	diff.inputs(before.Inputs, after.Inputs)
	diff.outputs(before.Outputs, after.Outputs)
	diff.providers(before.Providers, after.Providers)
	diff.engine(before.EngineRequirements, after.EngineRequirements)
	diff.modules(before.ModuleCalls, after.ModuleCalls)
	diff.resources(before.Resources, after.Resources)
	diff.moves(before.Moves, after.Moves)
	diff.indicators(before.Indicators, after.Indicators)

	if diff == nil {
		return []Change{}
	}
	return diff
}

type changeSet []Change

func (changes *changeSet) add(kind string, severity Severity, subject, message string, before, after *Source) {
	*changes = append(*changes, Change{Kind: kind, Severity: severity, Subject: subject, Message: message, Before: before, After: after})
}

func (changes *changeSet) addValues(kind string, severity Severity, subject, message string, before, after *Source, old, current string) {
	*changes = append(*changes, Change{Kind: kind, Severity: severity, Subject: subject, Message: message,
		Before: before, After: after, BeforeValue: old, AfterValue: current})
}

func attributePreview(attr *Attribute) string {
	if attr == nil {
		return "Absent"
	}
	if attr.Optional {
		return "optional " + attr.Type.Kind
	}
	return "required " + attr.Type.Kind
}

func expressionPreview(expr *Expression) string {
	if expr == nil {
		return "Unspecified"
	}
	if expr.Evidence == Redacted {
		return "Redacted"
	}
	if len(expr.Literal) > 0 && len(expr.Literal) <= 160 {
		return string(expr.Literal)
	}
	return "See source declaration"
}

func (changes *changeSet) inputs(before, after []Input) {
	for _, pair := range match(before, after, func(i Input) string { return i.Name }) {
		subject := "var." + pair.key
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			severity, message := Additive, "An optional input was added."
			if b.Required {
				severity, message = Breaking, "A new input has no declared default and must be supplied."
			}
			changes.add("input.added", severity, subject, message, nil, &b.Source)
		case b == nil:
			changes.add("input.removed", Breaking, subject, "Existing callers may still pass the removed input.", &a.Source, nil)
		default:
			from, to := &a.Source, &b.Source
			if a.Required != b.Required {
				if b.Required {
					changes.add("input.required", Breaking, subject, "The input no longer has a default.", from, to)
				} else {
					changes.add("input.optional", Review, subject, "The input now has a default.", from, to)
				}
			}
			if a.Nullable != b.Nullable {
				if !b.Nullable && b.Required {
					changes.add("input.nullability", Breaking, subject, "Explicit null is no longer an accepted input.", from, to)
				} else {
					changes.add("input.nullability", Review, subject, "Null handling changed. Check callers that supply null.", from, to)
				}
			}
			for _, flag := range []struct {
				name          string
				before, after bool
			}{
				{"sensitivity", a.Sensitive, b.Sensitive}, {"ephemeral", a.Ephemeral, b.Ephemeral}, {"constant", a.Constant, b.Constant},
			} {
				if flag.before != flag.after {
					changes.add("input."+flag.name, Review, subject, "An input handling flag changed.", from, to)
				}
			}
			if a.Deprecated != b.Deprecated {
				changes.add("input.deprecation", Review, subject, "The deprecation declaration changed.", from, to)
			}
			if a.Default != nil && b.Default != nil && expressionChanged(a.Default, b.Default) {
				changes.addValues("input.default", Review, subject, "The declared default changed. Omitted arguments may now behave differently.", &a.Default.Source, &b.Default.Source, expressionPreview(a.Default), expressionPreview(b.Default))
			}
			if ruleConditions(a.Validations) != ruleConditions(b.Validations) {
				changes.add("input.validation", Review, subject, "A validation predicate changed. Test representative callers.", from, to)
			}
			changes.types("input", subject, a.Type, b.Type, from, to)
		}
	}
}

func (changes *changeSet) types(kind, subject string, a, b Type, from, to *Source) {
	if a.Kind != b.Kind {
		severity := Review
		if kind == "input" && a.Kind == "any" && b.Kind != "unknown" {
			severity = Breaking
		}
		changes.addValues(kind+".type", severity, subject, fmt.Sprintf("The type changed from %s to %s.", a.Kind, b.Kind), from, to, a.Kind, b.Kind)
		return
	}
	for _, pair := range match(a.Attributes, b.Attributes, func(attr Attribute) string { return attr.Name }) {
		field := subject + "." + pair.key
		left, right := pair.before, pair.after
		switch {
		case left == nil:
			if kind == "input" && !right.Optional {
				changes.addValues(kind+".field_required", Breaking, field, "A new object attribute is required.", from, to, attributePreview(left), attributePreview(right))
			} else {
				changes.addValues(kind+".field_added", Review, field, "An object attribute was added.", from, to, attributePreview(left), attributePreview(right))
			}
		case right == nil:
			severity := Review
			if kind == "output" {
				severity = Breaking
			}
			changes.addValues(kind+".field_removed", severity, field, "An object attribute was removed.", from, to, attributePreview(left), attributePreview(right))
		default:
			if left.Optional != right.Optional {
				severity := Review
				if kind == "input" && !right.Optional {
					severity = Breaking
				}
				changes.addValues(kind+".field_optional", severity, field, "The attribute's optionality changed.", from, to, attributePreview(left), attributePreview(right))
			}
			if expressionChanged(left.Default, right.Default) {
				changes.addValues(kind+".field_default", Review, field, "An attribute default changed.", from, to, expressionPreview(left.Default), expressionPreview(right.Default))
			}
			changes.types(kind, field, left.Type, right.Type, from, to)
		}
	}
	if a.Element != nil && b.Element != nil {
		changes.types(kind, subject+"[*]", *a.Element, *b.Element, from, to)
	}
	if len(a.Elements) != len(b.Elements) {
		changes.add(kind+".tuple_length", Review, subject, "The tuple length changed.", from, to)
	}
	for i := 0; i < len(a.Elements) && i < len(b.Elements); i++ {
		changes.types(kind, fmt.Sprintf("%s[%d]", subject, i), a.Elements[i], b.Elements[i], from, to)
	}
}

func (changes *changeSet) outputs(before, after []Output) {
	for _, pair := range match(before, after, func(o Output) string { return o.Name }) {
		subject := "output." + pair.key
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			changes.add("output.added", Additive, subject, "An output was added.", nil, &b.Source)
		case b == nil:
			changes.add("output.removed", Breaking, subject, "Existing configurations may reference the removed output.", &a.Source, nil)
		default:
			from, to := &a.Source, &b.Source
			if a.Type != nil && b.Type != nil {
				changes.types("output", subject, *a.Type, *b.Type, from, to)
			}
			if a.TypeEvidence != b.TypeEvidence {
				changes.add("output.type_evidence", Review, subject, "The evidence available for the output type changed.", from, to)
			}
			if a.Sensitive != b.Sensitive || a.Ephemeral != b.Ephemeral {
				changes.add("output.handling", Review, subject, "The output's sensitive or ephemeral flag changed.", from, to)
			}
			if a.Deprecated != b.Deprecated {
				changes.add("output.deprecation", Review, subject, "The output's deprecation declaration changed.", from, to)
			}
			if expressionChanged(a.Value, b.Value) {
				changes.add("output.references", Review, subject, "The output expression's referenced addresses or evidence changed.", from, to)
			}
			if ruleConditions(a.Preconditions) != ruleConditions(b.Preconditions) {
				changes.add("output.precondition", Review, subject, "An output precondition changed.", from, to)
			}
		}
	}
}

func (changes *changeSet) providers(before, after []Provider) {
	for _, pair := range match(before, after, func(p Provider) string { return p.Name }) {
		subject := "provider." + pair.key
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			changes.add("provider.added", Review, subject, "A provider requirement was added.", nil, &b.Source)
		case b == nil:
			changes.add("provider.removed", Review, subject, "A provider requirement was removed.", &a.Source, nil)
		default:
			from, to := &a.Source, &b.Source
			if a.TerraformAddress != b.TerraformAddress || a.OpenTofuAddress != b.OpenTofuAddress {
				changes.add("provider.source", Review, subject, "The provider source address changed. Keep origin identity and installed-state compatibility in view.", from, to)
			}
			if expressionChanged(a.Version, b.Version) {
				changes.addValues("provider.constraint", Review, subject, "The provider constraint changed. Check other constraints on the same origin.", from, to, expressionPreview(a.Version), expressionPreview(b.Version))
			}
			if listedReferences(a.Aliases) != listedReferences(b.Aliases) {
				changes.add("provider.aliases", Review, subject, "The required provider alias list changed.", from, to)
			}
		}
	}
}

func (changes *changeSet) engine(a, b []EngineRequirement) {
	values := func(requirements []EngineRequirement) string {
		values := make([]string, 0, len(requirements))
		for _, requirement := range requirements {
			values = append(values, comparableExpression(requirement.Constraint))
		}
		sort.Strings(values)
		return strings.Join(values, "\n")
	}
	if values(a) != values(b) {
		var before, after *Source
		if len(a) > 0 && a[0].Constraint != nil {
			before = &a[0].Constraint.Source
		}
		if len(b) > 0 && b[0].Constraint != nil {
			after = &b[0].Constraint.Source
		}
		changes.add("engine.constraint", Review, "terraform.required_version", "The engine constraints changed.", before, after)
	}
}

func (changes *changeSet) modules(before, after []ModuleCall) {
	for _, pair := range match(before, after, func(m ModuleCall) string { return m.Name }) {
		subject := "module." + pair.key
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			changes.add("module.added", Review, subject, "A nested module call was added.", nil, &b.Source)
		case b == nil:
			changes.add("module.removed", Review, subject, "A nested module call was removed.", &a.Source, nil)
		default:
			from, to := &a.Source, &b.Source
			if expressionChanged(a.Address, b.Address) || expressionChanged(a.Version, b.Version) {
				changes.add("module.source", Review, subject, "The nested module source or version expression changed.", from, to)
			}
			if expressionChanged(a.Count, b.Count) || expressionChanged(a.ForEach, b.ForEach) {
				changes.add("module.condition", Review, subject, "The module's instance expression changed.", from, to)
			}
			if listedBindings(a.Providers) != listedBindings(b.Providers) {
				changes.add("module.providers", Review, subject, "The module's provider configuration mapping changed.", from, to)
			}
		}
	}
}

func (changes *changeSet) resources(before, after []Resource) {
	for _, pair := range match(before, after, func(r Resource) string { return r.Address }) {
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			changes.add("resource.added", Review, pair.key, "A resource address was added.", nil, &b.Source)
		case b == nil:
			changes.add("resource.removed", Review, pair.key, "A resource address disappeared. Check the move declarations and a stateful rehearsal.", &a.Source, nil)
		default:
			from, to := &a.Source, &b.Source
			if expressionChanged(a.Count, b.Count) || expressionChanged(a.ForEach, b.ForEach) {
				changes.add("resource.condition", Review, pair.key, "The resource's instance expression changed.", from, to)
			}
			if referenceAddress(a.Provider) != referenceAddress(b.Provider) {
				changes.add("resource.provider", Review, pair.key, "The resource's explicit provider configuration changed.", from, to)
			}
		}
	}
}

func (changes *changeSet) moves(before, after []StateMove) {
	for _, pair := range match(before, after, func(m StateMove) string { return m.From.Address }) {
		a, b := pair.before, pair.after
		switch {
		case a == nil:
			changes.add("move.added", Review, pair.key, "A state move was declared. Verify its effect on a controlled existing-state fixture.", nil, &b.Source)
		case b == nil:
			changes.add("move.removed", Review, pair.key, "A historical state move was removed. Installations that still have the old address need a stateful rehearsal.", &a.Source, nil)
		default:
			if a.To.Address != b.To.Address {
				changes.addValues("move.destination", Review, pair.key, "The destination of a historical state move changed.", &a.Source, &b.Source, a.To.Address, b.To.Address)
			}
		}
	}
}

func (changes *changeSet) indicators(before, after []Indicator) {
	key := func(indicator Indicator) string { return indicator.Kind + " " + indicator.Subject }
	for _, pair := range match(distinct(before, key), distinct(after, key), key) {
		if pair.before == nil {
			changes.add("indicator.added", Review, pair.key, "A potential behavior indicator was found in the candidate source.", nil, &pair.after.Source)
		} else if pair.after == nil {
			changes.add("indicator.removed", Review, pair.key, "A potential behavior indicator disappeared from the candidate source.", &pair.before.Source, nil)
		}
	}
}

func expressionChanged(a, b *Expression) bool {
	if comparableExpression(a) != comparableExpression(b) {
		return true
	}
	return a != nil && b != nil && listedReferences(a.References) != listedReferences(b.References)
}

func ruleConditions(rules []Rule) string {
	var conditions []string
	for _, rule := range rules {
		conditions = append(conditions, comparableExpression(rule.Condition))
	}
	sort.Strings(conditions)
	return strings.Join(conditions, "\n")
}

func listedReferences(refs []Reference) string {
	addresses := make([]string, 0, len(refs))
	for _, ref := range refs {
		addresses = append(addresses, ref.Address)
	}
	sort.Strings(addresses)
	return strings.Join(addresses, "\n")
}

func listedBindings(bindings []ProviderBinding) string {
	addresses := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		addresses = append(addresses, binding.Local.Address+"="+binding.Parent.Address)
	}
	sort.Strings(addresses)
	return strings.Join(addresses, "\n")
}

func referenceAddress(ref *Reference) string {
	if ref == nil {
		return ""
	}
	return ref.Address
}

type comparison[T any] struct {
	key           string
	before, after *T
}

func match[T any](before, after []T, key func(T) string) []comparison[T] {
	pairs := make(map[string]comparison[T], len(before)+len(after))
	for i := range before {
		name := key(before[i])
		pairs[name] = comparison[T]{key: name, before: &before[i]}
	}
	for i := range after {
		name := key(after[i])
		pair := pairs[name]
		pair.key, pair.after = name, &after[i]
		pairs[name] = pair
	}
	names := make([]string, 0, len(pairs))
	for name := range pairs {
		names = append(names, name)
	}
	sort.Strings(names)
	values := make([]comparison[T], 0, len(names))
	for _, name := range names {
		values = append(values, pairs[name])
	}
	return values
}

func distinct[T any](values []T, key func(T) string) []T {
	seen := make(map[string]bool)
	result := make([]T, 0, len(values))
	for _, value := range values {
		name := key(value)
		if !seen[name] {
			result = append(result, value)
			seen[name] = true
		}
	}
	return result
}
