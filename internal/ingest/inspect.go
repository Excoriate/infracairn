package ingest

import (
	"context"
	"encoding/json"
)

// InspectModule derives version metadata from a regular staged archive using
// the same parsing and bounds as release ingestion. The input archive is read
// without executing or extracting its members.
func InspectModule(ctx context.Context, input Input, filename, subdir string) (string, json.RawMessage, error) {
	return inspectModule(ctx, input, filename, subdir)
}
