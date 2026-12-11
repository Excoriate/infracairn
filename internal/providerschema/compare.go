package providerschema

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
)

// Compare reports changes in the static projections under one exact,
// comparable source, engine version and platform. It makes no claim about
// provider behavior or migrations.
func Compare(before, after Projection) (Comparison, error) {
	if before.ProjectionVersion != ProjectionVersion || after.ProjectionVersion != ProjectionVersion ||
		before.Source == "" || before.Source != after.Source || before.OS == "" ||
		before.OS != after.OS || before.Arch == "" || before.Arch != after.Arch ||
		before.Engine != after.Engine || before.EngineVersion != after.EngineVersion ||
		!catalog.ValidProviderSchemaEngine(before.Engine, before.EngineVersion) {
		return Comparison{}, ErrScopeMismatch
	}
	d := differ{
		report: Comparison{
			BeforeReleaseID: before.ReleaseID, AfterReleaseID: after.ReleaseID,
			Source: before.Source, OS: before.OS, Arch: before.Arch, Engine: before.Engine,
			EngineVersion: before.EngineVersion, Changes: []Change{}, UnknownSections: []string{},
		},
		unknownPaths: map[string]struct{}{},
	}
	for _, projection := range []Projection{before, after} {
		for _, section := range projection.UnprojectedSections {
			d.unknown(pointer("", section))
		}
	}
	d.schema("/provider", before.Provider, after.Provider)
	d.schemas("/resource_schemas", before.Resources, after.Resources)
	d.schemas("/data_source_schemas", before.DataSources, after.DataSources)
	d.schemas("/ephemeral_resource_schemas", before.EphemeralResources, after.EphemeralResources)
	slices.SortFunc(d.report.Changes, func(a, b Change) int {
		if order := cmp.Compare(a.Path, b.Path); order != 0 {
			return order
		}
		return cmp.Compare(a.Kind, b.Kind)
	})
	d.report.UnknownSections = append(d.report.UnknownSections, slices.Sorted(maps.Keys(d.unknownPaths))...)
	return d.report, nil
}

type differ struct {
	report       Comparison
	unknownPaths map[string]struct{}
}

func (d *differ) change(path, kind, severity, message string) {
	if len(d.report.Changes) == maxDifferences {
		d.report.Truncated = true
		return
	}
	d.report.Changes = append(d.report.Changes, Change{path, kind, severity, message})
}

func (d *differ) unknown(path string) {
	if _, known := d.unknownPaths[path]; known {
		return
	}
	if len(d.unknownPaths) == maxDifferences {
		d.report.Truncated = true
		return
	}
	d.unknownPaths[path] = struct{}{}
}

func pointer(path, key string) string {
	key = strings.ReplaceAll(key, "~", "~0")
	return path + "/" + strings.ReplaceAll(key, "/", "~1")
}

func names[T any](before, after map[string]T) []string {
	keys := make(map[string]struct{}, len(before)+len(after))
	for key := range before {
		keys[key] = struct{}{}
	}
	for key := range after {
		keys[key] = struct{}{}
	}
	return slices.Sorted(maps.Keys(keys))
}

func (d *differ) schemas(path string, before, after map[string]*Schema) {
	if before == nil || after == nil {
		d.unknown(path)
		return
	}
	for _, key := range names(before, after) {
		entry := pointer(path, key)
		prior, okBefore := before[key]
		next, okAfter := after[key]
		switch {
		case !okBefore:
			d.change(entry, "schema.added", "compatible", "The schema is newly declared.")
		case !okAfter:
			d.change(entry, "schema.removed", "breaking", "The schema is no longer declared.")
		default:
			d.schema(entry, prior, next)
		}
	}
}

func (d *differ) schema(path string, before, after *Schema) {
	if before == nil || after == nil {
		d.unknown(path)
		return
	}
	switch {
	case (before.Version == nil) != (after.Version == nil):
		d.unknown(pointer(path, "version"))
	case before.Version != nil && *before.Version != *after.Version:
		d.change(pointer(path, "version"), "schema.version", "potential", "The state schema version changed. Check migration behavior independently.")
	}
	d.block(pointer(path, "block"), before.Block, after.Block)
}

func (d *differ) block(path string, before, after *Block) {
	if before == nil || after == nil {
		d.unknown(path)
		return
	}
	d.attributeSet(pointer(path, "attributes"), before.Attrs, after.Attrs)
	p := pointer(path, "block_types")
	for _, key := range names(before.Blocks, after.Blocks) {
		at := pointer(p, key)
		old := before.Blocks[key]
		next := after.Blocks[key]
		switch {
		case old == nil && next == nil:
			d.unknown(at)
		case old == nil:
			severity := "compatible"
			if bound(next.Min) > 0 {
				severity = "breaking"
			}
			d.change(at, "block.added", severity, "A nested block is newly declared.")
		case next == nil:
			d.change(at, "block.removed", "breaking", "The nested block is no longer declared.")
		default:
			d.nesting(at, old.Mode, next.Mode)
			d.bounds(at, old, next)
			d.block(pointer(at, "block"), old.Body, next.Body)
		}
	}
	d.documentation(path, before.Description, after.Description, before.DescriptionKind, after.DescriptionKind, before.Deprecated, after.Deprecated)
	d.deprecationText(path, before.DeprecationMessage, after.DeprecationMessage)
}

func (d *differ) bounds(path string, before, after *NestedBlock) {
	minimumBefore, minimumAfter := bound(before.Min), bound(after.Min)
	if minimumBefore != minimumAfter {
		severity := "compatible"
		if minimumAfter > minimumBefore {
			severity = "breaking"
		}
		d.change(pointer(path, "min_items"), "block.minimum", severity, "The minimum number of nested blocks changed.")
	}
	maximumBefore, maximumAfter := bound(before.Max), bound(after.Max)
	if maximumBefore != maximumAfter {
		severity := "compatible"
		if maximumAfter != 0 && (maximumBefore == 0 || maximumAfter < maximumBefore) {
			severity = "breaking"
		}
		d.change(pointer(path, "max_items"), "block.maximum", severity, "The maximum number of nested blocks changed.")
	}
}

func bound(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

func (d *differ) nesting(path, before, after string) {
	point := pointer(path, "nesting_mode")
	if before == "unknown" || after == "unknown" || before == "" || after == "" {
		d.unknown(point)
	} else if before != after {
		d.change(point, "nesting.changed", "breaking", "The nesting representation changed.")
	}
}

func (d *differ) attributeSet(path string, before, after map[string]*Attribute) {
	for _, key := range names(before, after) {
		at := pointer(path, key)
		old, next := before[key], after[key]
		switch {
		case old == nil && next == nil:
			d.unknown(at)
		case old == nil:
			severity := "compatible"
			if truth(next.Required) {
				severity = "breaking"
			}
			d.change(at, "attribute.added", severity, "The attribute is newly declared.")
		case next == nil:
			d.change(at, "attribute.removed", "breaking", "The attribute is no longer available as a configuration input or readable output.")
		default:
			d.attribute(at, old, next)
		}
	}
}

func (d *differ) attribute(path string, before, after *Attribute) {
	switch {
	case before.Nested != nil && after.Nested != nil:
		point := pointer(path, "nested_type")
		d.nesting(point, before.Nested.Mode, after.Nested.Mode)
		d.attributeSet(pointer(point, "attributes"), before.Nested.Attrs, after.Nested.Attrs)
	case before.Type != nil && after.Type != nil:
		d.types(pointer(path, "type"), before.Type, after.Type)
	case (before.Nested != nil && after.Type != nil) || (before.Type != nil && after.Nested != nil):
		d.change(path, "attribute.type_form", "breaking", "The attribute switched between a nested attribute and a value type.")
	default:
		d.unknown(pointer(path, "type"))
	}
	d.attributeFlags(path, before, after)
	d.documentation(path, before.Description, after.Description, before.DescriptionKind, after.DescriptionKind, before.Deprecated, after.Deprecated)
	d.deprecationText(path, before.DeprecationMessage, after.DeprecationMessage)
}

func (d *differ) attributeFlags(path string, before, after *Attribute) {
	if truth(before.Required) != truth(after.Required) {
		if truth(after.Required) {
			d.change(pointer(path, "required"), "attribute.required", "breaking", "The configuration now has to provide this attribute.")
		} else {
			d.change(pointer(path, "required"), "attribute.required", "compatible", "The configuration no longer has to provide this attribute.")
		}
	}
	acceptedBefore := truth(before.Optional) || truth(before.Required)
	acceptedAfter := truth(after.Optional) || truth(after.Required)
	if acceptedBefore && !acceptedAfter {
		d.change(pointer(path, "optional"), "attribute.input_removed", "breaking", "The attribute no longer accepts a configuration value.")
	} else if !acceptedBefore && truth(after.Optional) {
		d.change(pointer(path, "optional"), "attribute.input_added", "compatible", "The attribute now accepts an optional configuration value.")
	}
	if truth(before.Computed) != truth(after.Computed) {
		d.change(pointer(path, "computed"), "attribute.computed", "potential", "The provider's responsibility for producing the value changed.")
	}
	if truth(before.Sensitive) != truth(after.Sensitive) {
		d.change(pointer(path, "sensitive"), "attribute.sensitive", "potential", "The treatment of this attribute as sensitive changed.")
	}
	if truth(before.WriteOnly) != truth(after.WriteOnly) {
		severity := "potential"
		if truth(after.WriteOnly) {
			severity = "breaking"
		}
		d.change(pointer(path, "write_only"), "attribute.write_only", severity, "The write-only setting for this attribute changed.")
	}
}

func (d *differ) documentation(path, oldDescription, newDescription, oldKind, newKind string, oldDeprecated, newDeprecated *bool) {
	if oldDescription != newDescription || oldKind != newKind {
		d.change(pointer(path, "description"), "documentation.changed", "info", "The engine-reported description changed.")
	}
	if truth(oldDeprecated) != truth(newDeprecated) {
		d.change(pointer(path, "deprecated"), "deprecation.changed", "info", "The engine-reported deprecation setting changed.")
	}
}

func (d *differ) deprecationText(path, before, after string) {
	if before != after {
		d.change(pointer(path, "deprecation_message"), "deprecation.message_changed", "info", "The engine-reported deprecation message changed.")
	}
}

func (d *differ) types(path string, before, after *Type) {
	if before == nil || after == nil || before.Kind == "unknown" || after.Kind == "unknown" {
		d.unknown(path)
		return
	}
	if before.Kind != after.Kind {
		severity := "breaking"
		if before.Kind == "dynamic" || after.Kind == "dynamic" {
			severity = "potential"
		}
		d.change(path, "type.changed", severity, "The value type changed.")
		return
	}
	switch before.Kind {
	case "list", "map", "set":
		d.types(pointer(path, "element"), before.Element, after.Element)
	case "object":
		d.objectFields(path, before, after)
	case "tuple":
		if len(before.Tuple) != len(after.Tuple) {
			d.change(path, "type.tuple_length", "breaking", "The number of tuple elements changed.")
			return
		}
		at := pointer(path, "tuple")
		for i, entry := range before.Tuple {
			d.types(pointer(at, strconv.Itoa(i)), entry, after.Tuple[i])
		}
	}
}

func (d *differ) objectFields(path string, before, after *Type) {
	at := pointer(path, "fields")
	for _, key := range names(before.Fields, after.Fields) {
		point := pointer(at, key)
		old, next := before.Fields[key], after.Fields[key]
		_, wasOptional := slices.BinarySearch(before.Optional, key)
		_, isOptional := slices.BinarySearch(after.Optional, key)
		switch {
		case old == nil && next == nil:
			d.unknown(point)
		case old == nil:
			severity := "breaking"
			if isOptional {
				severity = "compatible"
			}
			d.change(point, "type.field_added", severity, "The object type has a new field.")
		case next == nil:
			d.change(point, "type.field_removed", "breaking", "The object type no longer defines the field.")
		default:
			if wasOptional != isOptional {
				severity := "compatible"
				if !isOptional {
					severity = "breaking"
				}
				d.change(point, "type.field_optional", severity, "The object field's optionality changed.")
			}
			d.types(point, old, next)
		}
	}
}
