package cli

import (
	"net/http"

	"github.com/Excoriate/infracairn/internal/mirrorsync"
)

const mirrorIntentPath = "/api/v1/mirror-intents"

func mirrorCommand(args []string) (invocation, *failure) {
	if len(args) == 1 && args[0] == "list" {
		return get(mirrorIntentPath, nil, arrayField("intents", func(row any) bool {
			return validMirrorIntent(row, "")
		})), nil
	}
	if len(args) != 2 || !mirrorsync.ValidIntentID(args[1]) {
		return invocation{}, usage("Usage: infracairn mirror list | status <intent-id> | sync <intent-id>")
	}
	id := args[1]
	path := mirrorIntentPath + "/" + id
	switch args[0] {
	case "status":
		return get(path, nil, func(value any) bool {
			m, ok := value.(map[string]any)
			return ok && validMirrorIntent(m["intent"], id)
		}), nil
	case "sync":
		return invocation{
			method: http.MethodPost, path: path + "/sync",
			recovery: "Run infracairn mirror status " + id + " to inspect the intent before retrying.",
			validate: func(value any) bool {
				m, ok := value.(map[string]any)
				if !ok || m["intent_id"] != id {
					return false
				}
				created, createdOK := m["created"].(bool)
				release, releaseOK := m["release"].(map[string]any)
				manifest, manifestOK := release["manifest"].(map[string]any)
				if !createdOK || !releaseOK || !manifestOK {
					return false
				}
				a := readCoordinate(manifest)
				return a.kind == "mirror" && validAddress(a.kind, a.namespace, a.name, a.system, a.origin) &&
					validVersion(a.version) && releaseResult(a.id())(release) && (!created || release["state"] == "candidate")
			},
		}, nil
	default:
		return invocation{}, usage("Usage: infracairn mirror list | status <intent-id> | sync <intent-id>")
	}
}

func validMirrorIntent(value any, expectedID string) bool {
	m, ok := value.(map[string]any)
	id, idOK := m["id"].(string)
	address, addressOK := m["address"].(map[string]any)
	version, versionOK := m["version"].(string)
	_, suppressedOK := m["suppressed"].(bool)
	targets, targetsOK := m["platforms"].([]any)
	if !ok || !idOK || !mirrorsync.ValidIntentID(id) || expectedID != "" && id != expectedID ||
		!addressOK || !versionOK || !validVersion(version) || !suppressedOK || !targetsOK || len(targets) == 0 {
		return false
	}
	a := readCoordinate(address)
	a.version = version
	if a.kind != "mirror" || !validAddress(a.kind, a.namespace, a.name, a.system, a.origin) {
		return false
	}
	for _, platform := range targets {
		if !stringFields(platform, "os", "arch") {
			return false
		}
	}
	if summary, exists := m["release"]; exists {
		release, ok := summary.(map[string]any)
		digest, digestOK := release["manifest_sha256"].(string)
		state, stateOK := release["state"].(string)
		return ok && release["id"] == a.id() && digestOK && releaseIDPattern.MatchString(digest) &&
			stateOK && (state == "candidate" || state == "active" || state == "revoked")
	}
	return true
}
