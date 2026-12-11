package contracts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

func source(r hcl.Range) Source {
	return Source{r.Filename, r.Start.Line, r.Start.Column, r.End.Line, r.End.Column}
}

func staticValue(expr hcl.Expression) (cty.Value, bool) {
	r := expr.Range()
	if r.End.Byte-r.Start.Byte > maxExpressionBytes || !literalSyntax(expr, 0) {
		return cty.NilVal, false
	}
	v, diagnostics := expr.Value(nil)
	return v, !diagnostics.HasErrors() && v != cty.NilVal && v.IsWhollyKnown()
}

const maxTreeDepth = 64

// Recognize literals before asking HCL for their values. An empty evaluation
// context disables external functions, but by itself still permits expanding
// arbitrarily nested for-expressions and templates.
func literalSyntax(expr hcl.Expression, depth int) bool {
	if depth > maxTreeDepth {
		return false
	}
	switch node := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return true
	case *hclsyntax.TemplateExpr:
		return node.IsStringLiteral()
	case *hclsyntax.ParenthesesExpr:
		return literalSyntax(node.Expression, depth+1)
	case *hclsyntax.UnaryOpExpr:
		return (node.Op == hclsyntax.OpNegate || node.Op == hclsyntax.OpLogicalNot) && literalSyntax(node.Val, depth+1)
	case *hclsyntax.ObjectConsKeyExpr:
		return hcl.ExprAsKeyword(node) != "" || literalSyntax(node.Wrapped, depth+1)
	case *hclsyntax.ObjectConsExpr:
		for _, item := range node.Items {
			if !literalSyntax(item.KeyExpr, depth+1) || !literalSyntax(item.ValueExpr, depth+1) {
				return false
			}
		}
		return true
	case *hclsyntax.TupleConsExpr:
		for _, item := range node.Exprs {
			if !literalSyntax(item, depth+1) {
				return false
			}
		}
		return true
	case hclsyntax.Expression:
		return false
	}

	// HCL JSON's nil context decodes structural data without evaluating
	// templates. Check object and tuple children before accepting that data.
	if values, diagnostics := hcl.ExprMap(expr); !diagnostics.HasErrors() {
		for _, item := range values {
			if !literalSyntax(item.Key, depth+1) || !literalSyntax(item.Value, depth+1) {
				return false
			}
		}
		return true
	}
	if values, diagnostics := hcl.ExprList(expr); !diagnostics.HasErrors() {
		for _, item := range values {
			if !literalSyntax(item, depth+1) {
				return false
			}
		}
		return true
	}
	v, diagnostics := expr.Value(nil)
	if diagnostics.HasErrors() || v == cty.NilVal || !v.IsKnown() {
		return false
	}
	if !v.IsNull() && v.Type() == cty.String {
		return !strings.Contains(v.AsString(), "${") && !strings.Contains(v.AsString(), "%{")
	}
	return true
}

func literalExpression(value cty.Value, origin Source, hide bool) *Expression {
	result := &Expression{Evidence: Declared, Source: origin}
	if hide {
		result.Evidence = Redacted
		return result
	}
	literal, err := ctyjson.Marshal(value, value.Type())
	if err != nil || len(literal) > maxExpressionBytes {
		result.Evidence = Unknown
		return result
	}
	result.Literal = literal
	return result
}

func (a analysis) describe(expr hcl.Expression, mode expressionMode) *Expression {
	r := expr.Range()
	value := &Expression{Evidence: Declared, Source: source(r), References: references(expr)}
	if mode == redact {
		value.Evidence = Redacted
		return value
	}
	if mode != referencesOnly {
		if v, ok := staticValue(expr); ok {
			result := literalExpression(v, value.Source, false)
			result.References = value.References
			return result
		}
	}
	value.Evidence = Unknown
	if mode == sourceText {
		data := a.files[r.Filename]
		if r.Start.Byte >= 0 && r.End.Byte <= len(data) && r.End.Byte >= r.Start.Byte &&
			r.End.Byte-r.Start.Byte <= maxExpressionBytes {
			value.Text = strings.TrimSpace(string(data[r.Start.Byte:r.End.Byte]))
		}
	}
	return value
}

type expressionMode int

const (
	safeLiteral expressionMode = iota
	sourceText
	referencesOnly
	redact
)

func (a analysis) attribute(attrs hcl.Attributes, name string, mode expressionMode) *Expression {
	if attr := attrs[name]; attr != nil {
		return a.describe(attr.Expr, mode)
	}
	return nil
}

func staticString(expr hcl.Expression) (string, bool) {
	value, ok := staticValue(expr)
	if !ok || value.IsNull() || value.Type() != cty.String {
		return "", false
	}
	return value.AsString(), true
}

func stringAttribute(attrs hcl.Attributes, name string) (string, error) {
	attr := attrs[name]
	if attr == nil {
		return "", nil
	}
	value, ok := staticString(attr.Expr)
	if !ok {
		return "", invalid(attr.Range, name+" must be a static string")
	}
	if len(value) > maxExpressionBytes {
		return "", fmt.Errorf("%w: %s metadata at %s", ErrAnalysisLimit, name, attr.Range.String())
	}
	return value, nil
}

func boolAttribute(attrs hcl.Attributes, name string, defaultValue bool) (bool, error) {
	attr := attrs[name]
	if attr == nil {
		return defaultValue, nil
	}
	value, ok := staticValue(attr.Expr)
	if !ok || value.IsNull() || value.Type() != cty.Bool {
		return false, invalid(attr.Range, name+" must be a static boolean")
	}
	return value.True(), nil
}

func references(expr hcl.Expression) []Reference {
	var refs []Reference
	for _, traversal := range expr.Variables() {
		refs = append(refs, Reference{Address: traversalAddress(traversal, false), Source: source(traversal.SourceRange())})
	}
	return refs
}

func traversalAddress(traversal hcl.Traversal, includeIndexes bool) string {
	var result strings.Builder
	for _, step := range traversal {
		switch part := step.(type) {
		case hcl.TraverseRoot:
			result.WriteString(part.Name)
		case hcl.TraverseAttr:
			result.WriteByte('.')
			result.WriteString(part.Name)
		case hcl.TraverseIndex:
			if includeIndexes {
				if data, err := ctyjson.Marshal(part.Key, part.Key.Type()); err == nil {
					result.WriteString("[" + string(data) + "]")
					continue
				}
			}
			result.WriteString("[*]")
		}
	}
	return result.String()
}

func describeTraversal(expr hcl.Expression) (Reference, error) {
	traversal, diagnostics := hcl.AbsTraversalForExpr(expr)
	if diagnostics.HasErrors() {
		return Reference{}, invalid(expr.Range(), "expected a static traversal")
	}
	return Reference{Address: traversalAddress(traversal, true), Source: source(expr.Range())}, nil
}

func parseType(expr hcl.Expression, hide bool) (Type, error) {
	r := expr.Range()
	if r.End.Byte-r.Start.Byte > maxExpressionBytes || !boundedTypeSyntax(expr, 0) {
		return Type{}, invalid(r, "type constructor exceeds static analysis or contains a computed default")
	}
	t, defaults, diagnostics := typeexpr.TypeConstraintWithDefaults(expr)
	if diagnostics.HasErrors() {
		return Type{}, invalid(expr.Range(), "invalid type constraint")
	}
	return typeTree(t, defaults, source(expr.Range()), hide), nil
}

// TypeConstraintWithDefaults evaluates optional() defaults. Walk the type
// constructors first so the evaluator only receives bounded literal defaults.
func boundedTypeSyntax(expr hcl.Expression, depth int) bool {
	if depth > maxTreeDepth {
		return false
	}
	call, diagnostics := hcl.ExprCall(expr)
	if diagnostics.HasErrors() || len(call.Arguments) == 0 {
		return true // The canonical type decoder validates unsupported forms.
	}
	switch call.Name {
	case "object":
		items, diagnostics := hcl.ExprMap(call.Arguments[0])
		if !diagnostics.HasErrors() {
			for _, item := range items {
				if !boundedTypeSyntax(item.Value, depth+1) {
					return false
				}
			}
		}
	case "tuple":
		items, diagnostics := hcl.ExprList(call.Arguments[0])
		if !diagnostics.HasErrors() {
			for _, item := range items {
				if !boundedTypeSyntax(item, depth+1) {
					return false
				}
			}
		}
	case "optional":
		if len(call.Arguments) == 2 && !literalSyntax(call.Arguments[1], 0) {
			return false
		}
		return boundedTypeSyntax(call.Arguments[0], depth+1)
	case "list", "map", "set":
		return boundedTypeSyntax(call.Arguments[0], depth+1)
	}
	return true
}

func typeTree(t cty.Type, defaults *typeexpr.Defaults, origin Source, hide bool) Type {
	switch {
	case t == cty.DynamicPseudoType:
		return Type{Kind: "any"}
	case t == cty.String:
		return Type{Kind: "string"}
	case t == cty.Number:
		return Type{Kind: "number"}
	case t == cty.Bool:
		return Type{Kind: "bool"}
	case t.IsCollectionType():
		kind := "list"
		switch {
		case t.IsSetType():
			kind = "set"
		case t.IsMapType():
			kind = "map"
		}
		element := typeTree(t.ElementType(), childDefaults(defaults, ""), origin, hide)
		return Type{Kind: kind, Element: &element}
	case t.IsTupleType():
		tree := Type{Kind: "tuple"}
		for i, child := range t.TupleElementTypes() {
			tree.Elements = append(tree.Elements, typeTree(child, childDefaults(defaults, fmt.Sprint(i)), origin, hide))
		}
		return tree
	case t.IsObjectType():
		tree := Type{Kind: "object"}
		attributes := t.AttributeTypes()
		names := make([]string, 0, len(attributes))
		for name := range attributes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			attr := Attribute{Name: name, Type: typeTree(attributes[name], childDefaults(defaults, name), origin, hide), Optional: t.AttributeOptional(name)}
			if defaults != nil {
				if v, ok := defaults.DefaultValues[name]; ok {
					attr.Default = literalExpression(v, origin, hide)
				}
			}
			tree.Attributes = append(tree.Attributes, attr)
		}
		return tree
	default:
		return Type{Kind: "unknown"}
	}
}

func childDefaults(defaults *typeexpr.Defaults, key string) *typeexpr.Defaults {
	if defaults == nil {
		return nil
	}
	return defaults.Children[key]
}

// Comparable expressions are compared without source coordinates. A hidden or
// unavailable value only contributes its presence and evidence, not equality.
func comparableExpression(expr *Expression) string {
	if expr == nil {
		return "absent"
	}
	if len(expr.Literal) > 0 {
		return "literal:" + string(expr.Literal)
	}
	if expr.Text == "" {
		return string(expr.Evidence)
	}
	if strings.HasSuffix(expr.Source.File, ".tf.json") {
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(expr.Text)); err == nil {
			return "json:" + compact.String()
		}
	}
	tokens, diagnostics := hclsyntax.LexExpression([]byte(expr.Text), expr.Source.File, hcl.InitialPos)
	if !diagnostics.HasErrors() {
		var normalized strings.Builder
		for _, token := range tokens {
			switch token.Type {
			case hclsyntax.TokenComment, hclsyntax.TokenNewline, hclsyntax.TokenEOF:
			default:
				normalized.WriteString(string(token.Bytes))
				normalized.WriteByte(0)
			}
		}
		return "hcl:" + normalized.String()
	}
	return "source:" + expr.Text
}
