package providerschema

import (
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"
)

type projector struct{ budget int }

func (p *projector) use(depth, limit int) error {
	p.budget--
	if p.budget < 0 || depth > limit {
		return ErrInvalid
	}
	return nil
}

func (p *projector) schema(src object) (*Schema, error) {
	if err := p.use(0, maxSchemaDepth); err != nil {
		return nil, err
	}
	version, err := numberField(src, "version")
	if err != nil {
		return nil, err
	}
	child, err := shape[object](src, "block")
	if err != nil {
		return nil, err
	}
	block, err := p.block(child, 0)
	return &Schema{Version: version, Block: block}, err
}

func (p *projector) block(src object, depth int) (*Block, error) {
	if src == nil {
		return nil, nil
	}
	if err := p.use(depth, maxSchemaDepth); err != nil {
		return nil, err
	}
	b := new(Block)
	var err error
	b.Description, b.DescriptionKind, b.Deprecated, err = documentation(src)
	if err != nil {
		return nil, err
	}
	if b.DeprecationMessage, err = deprecationMessage(src); err != nil {
		return nil, err
	}
	b.Attrs, err = p.attributes(src, depth)
	if err != nil {
		return nil, err
	}
	children, err := shape[object](src, "block_types")
	if err != nil {
		return nil, err
	}
	b.Blocks, err = projectMap(func(raw object) (*NestedBlock, error) {
		return p.nestedBlock(raw, depth+1)
	}, children)
	return b, err
}

func documentation(src object) (string, string, *bool, error) {
	desc, err := shape[string](src, "description")
	if err != nil || len(desc) > 64<<10 {
		return "", "", nil, ErrInvalid
	}
	kind, err := shape[string](src, "description_kind")
	if err != nil || len(kind) > 32 {
		return "", "", nil, ErrInvalid
	}
	deprecated, err := boolField(src, "deprecated")
	return desc, kind, deprecated, err
}

func deprecationMessage(src object) (string, error) {
	message, err := shape[string](src, "deprecation_message")
	if err != nil || len(message) > 64<<10 {
		return "", ErrInvalid
	}
	return message, nil
}

func (p *projector) nestedBlock(src object, depth int) (*NestedBlock, error) {
	if err := p.use(depth, maxSchemaDepth); err != nil {
		return nil, err
	}
	mode, err := nestingMode(src)
	if err != nil {
		return nil, err
	}
	minimum, err := numberField(src, "min_items")
	if err != nil {
		return nil, err
	}
	maximum, err := numberField(src, "max_items")
	if err != nil || (maximum != nil && *maximum > 0 && minimum != nil && *minimum > *maximum) {
		return nil, ErrInvalid
	}
	content, err := shape[object](src, "block")
	if err != nil {
		return nil, err
	}
	block, err := p.block(content, depth)
	return &NestedBlock{Mode: mode, Min: minimum, Max: maximum, Body: block}, err
}

func (p *projector) attributes(src object, depth int) (map[string]*Attribute, error) {
	attrs, err := shape[object](src, "attributes")
	if err != nil {
		return nil, err
	}
	return projectMap(func(raw object) (*Attribute, error) { return p.attribute(raw, depth) }, attrs)
}

func (p *projector) attribute(src object, depth int) (*Attribute, error) {
	if err := p.use(depth, maxSchemaDepth); err != nil {
		return nil, err
	}
	a := new(Attribute)
	var err error
	a.Description, a.DescriptionKind, a.Deprecated, err = documentation(src)
	if err != nil {
		return nil, err
	}
	if a.DeprecationMessage, err = deprecationMessage(src); err != nil {
		return nil, err
	}
	for key, flag := range map[string]**bool{
		"required": &a.Required, "optional": &a.Optional, "computed": &a.Computed,
		"sensitive": &a.Sensitive, "write_only": &a.WriteOnly,
	} {
		if *flag, err = boolField(src, key); err != nil {
			return nil, err
		}
	}
	if truth(a.Required) && (truth(a.Optional) || truth(a.Computed)) {
		return nil, ErrInvalid
	}
	nested, err := shape[object](src, "nested_type")
	if err != nil {
		return nil, err
	}
	if raw, declared := src["type"]; declared {
		if nested != nil {
			return nil, ErrInvalid
		}
		if a.Type, err = p.typeOf(raw, 0); err != nil {
			return nil, err
		}
	}
	if nested != nil {
		mode, err := nestingMode(nested)
		if err != nil {
			return nil, err
		}
		attrs, err := p.attributes(nested, depth+1)
		if err != nil {
			return nil, err
		}
		a.Nested = &NestedType{Mode: mode, Attrs: attrs}
	}
	return a, nil
}

func truth(flag *bool) bool { return flag != nil && *flag }

func nestingMode(src object) (string, error) {
	mode, err := shape[string](src, "nesting_mode")
	if err != nil || !schemaName.MatchString(mode) {
		return "", ErrInvalid
	}
	switch mode {
	case "single", "group", "list", "set", "map":
		return mode, nil
	default:
		return "unknown", nil
	}
}

func (p *projector) typeOf(raw any, depth int) (*Type, error) {
	if err := p.use(depth, maxTypeDepth); err != nil {
		return nil, err
	}
	switch value := raw.(type) {
	case string:
		switch value {
		case "string", "bool", "number", "dynamic":
			return &Type{Kind: value}, nil
		}
		if schemaName.MatchString(value) {
			return &Type{Kind: "unknown"}, nil
		}
	case []any:
		if len(value) < 2 || len(value) > 3 {
			return nil, ErrInvalid
		}
		kind, ok := value[0].(string)
		if !ok || !schemaName.MatchString(kind) {
			return nil, ErrInvalid
		}
		if len(value) == 3 && kind != "object" {
			return nil, ErrInvalid
		}
		switch kind {
		case "list", "map", "set":
			child, err := p.typeOf(value[1], depth+1)
			return &Type{Kind: kind, Element: child}, err
		case "object":
			return p.objectType(value, depth)
		case "tuple":
			return p.tupleType(value[1], depth)
		default:
			return &Type{Kind: "unknown"}, nil
		}
	}
	return nil, ErrInvalid
}

func (p *projector) objectType(value []any, depth int) (*Type, error) {
	fields, ok := value[1].(object)
	if !ok {
		return nil, ErrInvalid
	}
	result := &Type{Kind: "object", Fields: make(map[string]*Type, len(fields))}
	for key, raw := range fields {
		// Object type field names carry value keys, so they may include spaces
		// and punctuation. Preserve their identity before JSON Pointer escaping.
		if len(key) == 0 || len(key) > 256 || !norm.NFC.IsNormalString(key) || strings.ContainsRune(key, '\u0000') {
			return nil, ErrInvalid
		}
		child, err := p.typeOf(raw, depth+1)
		if err != nil {
			return nil, err
		}
		result.Fields[key] = child
	}
	if len(value) == 3 {
		names, ok := value[2].([]any)
		if !ok {
			return nil, ErrInvalid
		}
		seen := map[string]bool{}
		for _, raw := range names {
			name, ok := raw.(string)
			if !ok || result.Fields[name] == nil || seen[name] {
				return nil, ErrInvalid
			}
			seen[name] = true
			result.Optional = append(result.Optional, name)
		}
		slices.Sort(result.Optional)
	}
	return result, nil
}

func (p *projector) tupleType(raw any, depth int) (*Type, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, ErrInvalid
	}
	t := &Type{Kind: "tuple", Tuple: make([]*Type, 0, len(list))}
	for _, element := range list {
		child, err := p.typeOf(element, depth+1)
		if err != nil {
			return nil, err
		}
		t.Tuple = append(t.Tuple, child)
	}
	return t, nil
}
