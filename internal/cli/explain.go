package cli

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/Excoriate/infracairn/internal/contracts"
)

func explainConstraints(args []string, out, stderr io.Writer) int {
	const syntax = "Usage: infracairn constraints explain --file <query.json>"
	if len(args) == 0 || args[0] != "explain" {
		return writeFailure(stderr, usage(syntax))
	}
	flags := recognizer("constraints explain")
	path := flags.String("file", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *path == "" {
		return writeFailure(stderr, usage(syntax))
	}
	data, err := readRegular(*path, 256<<10, false)
	if err != nil {
		return writeFailure(stderr, usage("Use a regular JSON query file up to 256 KiB."))
	}
	var query contracts.ConstraintQuery
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(&query); err != nil {
		return writeFailure(stderr, usage("The constraint query has an invalid shape."))
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return writeFailure(stderr, usage("Provide exactly one constraint query."))
	}
	result, err := contracts.AnalyzeProviderConstraints(query)
	if err != nil {
		return writeFailure(stderr, usage("Check the provider address, constraint syntax, exact catalog versions and coverage flags."))
	}
	return writeJSON(out, stderr, result)
}
