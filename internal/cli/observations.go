package cli

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/Excoriate/infracairn/internal/adoption"
	"github.com/Excoriate/infracairn/internal/attestation"
)

func observationCommand(kind string, args []string) (invocation, *failure) {
	plural := "attestations"
	receipt := "attestation"
	var maxBytes int64 = attestation.MaxSubmissionBytes
	if kind == "deployment" {
		plural, receipt, maxBytes = "deployments", "deployment", adoption.MaxReportBytes
	}
	syntax := "Usage: infracairn " + kind + " list <release-id> | record --file <signed.json> <release-id>"
	if len(args) == 0 {
		return invocation{}, usage(syntax)
	}
	validate := func(v any, id string) bool {
		return exactObservation(v, kind, id)
	}
	switch args[0] {
	case "list":
		if len(args) == 2 && releaseIDPattern.MatchString(args[1]) {
			return get(observationPath(args[1], plural), nil, arrayField(plural, func(v any) bool {
				return validate(v, args[1])
			})), nil
		}
	case "show":
		if kind == "attest" && len(args) == 3 && releaseIDPattern.MatchString(args[1]) && releaseIDPattern.MatchString(args[2]) {
			return get(observationPath(args[1], plural)+"/"+args[2], nil, func(v any) bool {
				m, ok := v.(map[string]any)
				return ok && m["id"] == args[2] && validate(v, args[1]) && stringFields(v, "document", "signature")
			}), nil
		}
	case "record":
		flags := recognizer(kind + " record")
		file := flags.String("file", "", "")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 1 || *file == "" || !releaseIDPattern.MatchString(flags.Arg(0)) {
			return invocation{}, usage(syntax)
		}
		data, err := readRegular(*file, maxBytes, false)
		if err != nil || !json.Valid(data) {
			return invocation{}, usage("Read a bounded signed JSON observation from a regular file.")
		}
		id := flags.Arg(0)
		return invocation{method: http.MethodPost, path: observationPath(id, plural),
			body: bytes.NewReader(data), mediaType: "application/json",
			recovery: "Run infracairn " + kind + " list " + id + " to reconcile the exact submission before retrying.",
			validate: func(v any) bool {
				m, ok := v.(map[string]any)
				_, recorded := m["recorded"].(bool)
				return ok && recorded && validate(m[receipt], id)
			}}, nil
	}
	return invocation{}, usage(syntax)
}

func observationPath(id, plural string) string {
	return "/api/v1/releases/" + id + "/" + plural
}

func exactObservation(value any, kind, id string) bool {
	m, ok := value.(map[string]any)
	if !ok {
		return false
	}
	if kind == "attest" {
		return m["release_id"] == id && stringFields(value, "id", "format", "document_sha256", "signer_key_sha256", "status")
	}
	report, ok := m["report"].(map[string]any)
	release, bound := report["release"].(map[string]any)
	return ok && bound && release["release_id"] == id && stringFields(value, "statement_sha256", "accepted_at", "retain_until")
}
