package cli

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type responseTransport func(*http.Request) (*http.Response, error)

func (transport responseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

type observedResponseBody struct {
	*strings.Reader
	closed bool
}

func (body *observedResponseBody) Close() error {
	body.closed = true
	return nil
}

func TestResponseEnvelopeRetainsBoundaryContracts(t *testing.T) {
	const (
		jsonMedia   = "application/json; charset=utf-8"
		wrongMedia  = "text/plain"
		statusBody  = `{"database":"ready","storage_status":"unavailable"}`
		successBody = `{"ok":true}`
		successMax  = 64
		guidanceMax = 16 << 10
	)
	tests := []struct {
		name, media, body string
		status, exit      int
		code, message     string
	}{
		{"read-at-limit", jsonMedia, successBody + strings.Repeat(" ", successMax-len(successBody)), 200, ExitOK, "", ""},
		{"read-over-limit", jsonMedia, successBody + strings.Repeat(" ", successMax-len(successBody)+1), 200, ExitRemote,
			"invalid_response", "Registry response is incomplete or does not match the command contract."},
		{"read-with-wrong-media", wrongMedia, successBody, 200, ExitRemote,
			"invalid_response", "Registry response needs an application/json body."},
		{"read-with-reflected-credential", jsonMedia, `{"ok":true,"description":"` + fixtureToken + `"}`, 200, ExitRemote,
			"invalid_response", "Registry response is incomplete or does not match the command contract."},
		{"guidance-at-limit", jsonMedia, statusBody + strings.Repeat(" ", guidanceMax-len(statusBody)), 503, ExitUnavailable,
			"registry_unready", "Inspect the unavailable registry components and their operator logs."},
		{"guidance-over-limit", jsonMedia, statusBody + strings.Repeat(" ", guidanceMax-len(statusBody)+1), 503, ExitUnavailable,
			"registry_unavailable", "Registry did not respond in time or is unavailable."},
		{"guidance-with-wrong-media", wrongMedia, statusBody, 503, ExitUnavailable,
			"registry_unavailable", "Registry did not respond in time or is unavailable."},
		{"guidance-with-duplicate-key", jsonMedia, `{"database":"ready","database":"ready"}`, 503, ExitUnavailable,
			"registry_unavailable", "Registry did not respond in time or is unavailable."},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := &observedResponseBody{Reader: strings.NewReader(test.body)}
			client := apiClient{
				origin: &url.URL{Scheme: "https", Host: "registry.example"},
				token:  fixtureToken,
				http: &http.Client{Transport: responseTransport(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: test.status, Header: http.Header{"Content-Type": {test.media}}, Body: body}, nil
				})},
			}
			call := get("/api/v1/status", nil, func(value any) bool {
				result, ok := value.(map[string]any)
				return ok && result["ok"] == true
			})
			call.responseLimit = successMax
			result, failure := client.execute(t.Context(), call)
			if !body.closed {
				t.Fatal("response body was left open")
			}
			if test.exit == ExitOK {
				if failure != nil || result == nil {
					t.Fatalf("expected decoded result, got %v and %v", result, failure)
				}
				return
			}
			if result != nil || failure == nil || failure.exit != test.exit || failure.Code != test.code || failure.Message != test.message {
				t.Fatalf("expected %d, %s, %q, got %v and %+v", test.exit, test.code, test.message, result, failure)
			}
			if test.code == "registry_unready" && (len(failure.Checks) != 2 || failure.Checks["storage_status"] != "unavailable") {
				t.Fatalf("unexpected readiness checks %v", failure.Checks)
			}
		})
	}
}
