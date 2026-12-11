package adoption

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var reportFields = map[string]bool{
	"schema_version": false, "origin": false, "namespace": false,
	"workflow": false, "profile": false, "target": false,
	"engine": false, "engine_version": false, "workflow_run_sha256": false,
	"release": true, "prior": true, "lock_sha256": false,
	"observed_at": false, "result": false, "signature": false,
}

var artifactFields = map[string]bool{
	"release_id": false, "manifest_sha256": false, "archive_sha256": false,
}

// DecodeReport accepts only the v1 envelope and artifact fields. It accepts
// an unsigned report for a local signer. Verify requires a valid signature.
func DecodeReport(input io.Reader) (Report, error) {
	if input == nil {
		return Report{}, ErrFormat
	}
	raw, err := io.ReadAll(io.LimitReader(input, MaxReportBytes+1))
	if err != nil || len(raw) > MaxReportBytes || !utf8.Valid(raw) || !onlyFields(raw, reportFields) {
		return Report{}, ErrFormat
	}
	var report Report
	if err := json.Unmarshal(raw, &report); err != nil || report.validate() != nil {
		return Report{}, ErrFormat
	}
	if report.Signature != "" {
		if _, err := canonicalBase64(report.Signature, ed25519.SignatureSize); err != nil {
			return Report{}, ErrFormat
		}
	}
	return report.normalized(), nil
}

func onlyFields(raw []byte, fields map[string]bool) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return false
		}
		field, ok := token.(string)
		nested, allowed := fields[field]
		if !ok || !allowed || seen[field] {
			return false
		}
		seen[field] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) ||
			nested && !onlyFields(value, artifactFields) {
			return false
		}
	}
	last, err := d.Token()
	if err != nil || last != json.Delim('}') {
		return false
	}
	_, err = d.Token()
	return errors.Is(err, io.EOF)
}
