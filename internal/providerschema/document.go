package providerschema

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

type object map[string]any

// UnmarshalJSON keeps the submission envelope exact while preserving the
// submitted schema bytes for the digest. The document has its own decoder.
func (s *Submission) UnmarshalJSON(raw []byte) error {
	if len(raw) > MaxSubmissionBytes || !utf8.Valid(raw) {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return ErrInvalid
	}
	var result Submission
	fields := map[string]any{
		"source": &result.Source, "os": &result.OS, "arch": &result.Arch, "archive_sha256": &result.ArchiveSHA256,
		"engine": &result.Engine, "engine_version": &result.EngineVersion, "schema": &result.Schema,
	}
	for d.More() {
		token, err := d.Token()
		name, key := token.(string)
		field, present := fields[name]
		if err != nil || !key || !present || d.Decode(field) != nil {
			return ErrInvalid
		}
		delete(fields, name)
	}
	if end, err := d.Token(); err != nil || end != json.Delim('}') || len(fields) != 0 {
		return ErrInvalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	*s = result
	return nil
}

func document(raw []byte) (object, error) {
	if len(raw) == 0 || len(raw) > MaxSchemaBytes || !utf8.Valid(raw) {
		return nil, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	budget := maxDocumentTokens
	content, err := readValue(d, 0, &budget)
	root, valid := content.(object)
	if err != nil || !valid {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalid
	}
	return root, nil
}

func readValue(d *json.Decoder, depth int, budget *int) (any, error) {
	if depth > maxJSONDepth || *budget <= 0 {
		return nil, ErrInvalid
	}
	(*budget)--
	t, err := d.Token()
	if err != nil {
		return nil, ErrInvalid
	}
	switch t {
	case json.Delim('{'):
		result := make(object)
		for d.More() {
			if *budget <= 0 {
				return nil, ErrInvalid
			}
			(*budget)--
			key, err := d.Token()
			name, valid := key.(string)
			if err != nil || !valid || len(name) > 1024 || len(result) >= maxCollectionValues {
				return nil, ErrInvalid
			}
			if _, duplicate := result[name]; duplicate {
				return nil, ErrInvalid
			}
			result[name], err = readValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrInvalid
		}
		return result, nil
	case json.Delim('['):
		result := []any{}
		for d.More() {
			if len(result) >= maxCollectionValues {
				return nil, ErrInvalid
			}
			next, err := readValue(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
			result = append(result, next)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrInvalid
		}
		return result, nil
	case json.Delim('}'), json.Delim(']'):
		return nil, ErrInvalid
	default:
		return t, nil
	}
}

func shape[T any](o object, key string) (T, error) {
	raw, present := o[key]
	if !present {
		var absent T
		return absent, nil
	}
	value, ok := raw.(T)
	if !ok {
		return value, ErrInvalid
	}
	return value, nil
}

func boolField(o object, key string) (*bool, error) {
	if _, present := o[key]; !present {
		return nil, nil
	}
	value, err := shape[bool](o, key)
	return &value, err
}

func numberField(o object, key string) (*int64, error) {
	if _, present := o[key]; !present {
		return nil, nil
	}
	value, err := shape[json.Number](o, key)
	if err != nil {
		return nil, err
	}
	v, err := value.Int64()
	if err != nil || v < 0 {
		return nil, ErrInvalid
	}
	return &v, nil
}
