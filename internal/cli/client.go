package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
)

const (
	maxResponse        = 16 << 20
	maxProblemResponse = 16 << 10
)

var errResponseMediaType = errors.New("registry response is not application/json")

type apiClient struct {
	origin *url.URL
	http   *http.Client
	token  string
}

func newClient(opts globalOptions, getenv func(string) string) (*apiClient, *failure) {
	origin, err := url.Parse(opts.origin)
	if err != nil || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" ||
		origin.ForceQuery || origin.Fragment != "" || origin.RawPath != "" || origin.Opaque != "" ||
		(origin.Path != "" && origin.Path != "/") {
		return nil, usage("Set --url or INFRACAIRN_URL to an HTTPS registry origin without paths, credentials, or query parameters.")
	}
	if origin.Scheme != "https" {
		ip, err := netip.ParseAddr(origin.Hostname())
		if origin.Scheme != "http" || !opts.allowLoopback || err != nil || ip.Zone() != "" || !ip.IsLoopback() {
			return nil, usage("HTTPS is required. --allow-http-loopback permits HTTP only on a literal loopback IP.")
		}
	}
	origin.Path = ""
	var token string
	if opts.tokenPath != "" {
		data, err := readRegular(opts.tokenPath, 8192, true)
		if err != nil {
			return nil, usage("Cannot read token file. Use a private, regular file of at most 8192 bytes.")
		}
		token = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if token == "" {
			return nil, usage("Token file is empty.")
		}
	} else {
		token = getenv("INFRACAIRN_TOKEN")
	}
	if len(token) > 8192 || strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		return nil, usage("The token must consist of visible ASCII characters with no whitespace.")
	}
	var transport http.RoundTripper
	if opts.caPath != "" {
		if origin.Scheme != "https" {
			return nil, usage("Use --ca-file only with an HTTPS registry origin.")
		}
		data, err := readRegular(opts.caPath, 1<<20, false)
		if err != nil {
			return nil, usage("Read additional CA roots from a regular PEM file up to 1 MiB.")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, usage("The CA file must contain at least one PEM certificate.")
		}
		base, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, &failure{Code: "tls_configuration_unavailable",
				Message: "This HTTP transport cannot load additional trust roots.", exit: ExitRemote}
		}
		t := base.Clone()
		t.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		transport = t
	}
	return &apiClient{
		origin: origin,
		http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		token: token,
	}, nil
}

func (c *apiClient) execute(ctx context.Context, call invocation) (any, *failure) {
	u := *c.origin
	u.Path = call.path
	u.RawQuery = call.query.Encode()
	req, err := http.NewRequestWithContext(ctx, call.method, u.String(), call.body)
	if err != nil {
		return nil, usage("Cannot construct the registry request.")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "infracairn-cli/"+Version)
	if call.mediaType != "" {
		req.Header.Set("Content-Type", call.mediaType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		message := "Could not reach the registry. Check DNS, TLS, network access, and timeout."
		if errors.Is(err, context.DeadlineExceeded) {
			message = "The registry request exceeded its deadline."
		} else if errors.Is(err, context.Canceled) {
			message = "The registry request was cancelled."
		}
		return nil, call.uncertain(&failure{Code: "transport_unavailable", Message: message, exit: ExitUnavailable})
	}
	defer resp.Body.Close()

	contentType := resp.Header.Get("Content-Type")
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		f := httpFailure(resp.StatusCode)
		if value, err := readRegistryJSON(contentType, resp.Body, maxProblemResponse); err == nil {
			f.applyRegistryGuidance(value, call.path)
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout ||
			resp.StatusCode >= 300 && resp.StatusCode < 400 {
			f = call.uncertain(f)
		}
		return nil, f
	}
	limit := call.responseLimit
	if limit == 0 {
		limit = maxResponse
	}
	value, err := readRegistryJSON(contentType, resp.Body, limit)
	if errors.Is(err, errResponseMediaType) {
		return nil, call.uncertain(&failure{Code: "invalid_response", Message: "Registry response needs an application/json body.", exit: ExitRemote})
	}
	if err != nil || !call.validate(value) || containsToken(value, c.token) {
		return nil, call.uncertain(&failure{Code: "invalid_response", Message: "Registry response is incomplete or does not match the command contract.", exit: ExitRemote})
	}
	return value, nil
}

func (i invocation) uncertain(f *failure) *failure {
	if i.recovery == "" {
		return f
	}
	f.Outcome = "unknown"
	f.Recovery = i.recovery
	f.exit = ExitUnavailable
	return f
}

func readRegistryJSON(contentType string, body io.Reader, limit int64) (any, error) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return nil, errResponseMediaType
	}
	bounded := &io.LimitedReader{R: body, N: limit + 1}
	value, err := decodeJSON(bounded)
	if err != nil {
		return nil, err
	}
	if bounded.N == 0 {
		return nil, errors.New("registry JSON exceeds the response limit")
	}
	return value, nil
}

func decodeJSON(r io.Reader) (any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	value, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("JSON must contain exactly one value")
	}
	return value, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, errors.New("JSON nesting exceeds 128 levels")
	}
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			name, ok := key.(string)
			if !ok {
				return nil, errors.New("JSON object key is not a string")
			}
			if _, duplicate := object[name]; duplicate {
				return nil, errors.New("JSON contains a duplicate key")
			}
			value, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = value
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return nil, errors.New("JSON object is incomplete")
		}
		return object, nil
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			value, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return nil, errors.New("JSON array is incomplete")
		}
		return list, nil
	case json.Delim('}'), json.Delim(']'):
		return nil, errors.New("unexpected end of JSON object or array")
	default:
		return token, nil
	}
}

func containsToken(value any, token string) bool {
	if token == "" {
		return false
	}
	switch v := value.(type) {
	case string:
		return strings.Contains(v, token)
	case json.Number:
		return strings.Contains(v.String(), token)
	case map[string]any:
		for key, element := range v {
			if strings.Contains(key, token) || containsToken(element, token) {
				return true
			}
		}
	case []any:
		for _, element := range v {
			if containsToken(element, token) {
				return true
			}
		}
	}
	return false
}

func httpFailure(status int) *failure {
	f := &failure{Status: status, Code: "remote_failure", Message: "Registry did not complete the request.", exit: ExitRemote}
	switch status {
	case http.StatusUnauthorized:
		f.Code, f.Message, f.exit = "authentication_required", "Registry did not accept the credentials.", ExitAccess
	case http.StatusForbidden:
		f.Code, f.Message, f.exit = "access_denied", "The active identity lacks permission for this operation.", ExitAccess
	case http.StatusNotFound, http.StatusGone:
		f.Code, f.Message, f.exit = "resource_unavailable", "The requested resource is unavailable to this identity.", ExitNotFound
	case http.StatusConflict, http.StatusPreconditionFailed:
		f.Code, f.Message, f.exit = "state_conflict", "Current registry state conflicts with the request. Inspect the release before retrying.", ExitConflict
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType:
		f.Code, f.Message, f.exit = "request_rejected", "Registry rejected the input or its policy prerequisites.", ExitRejected
	case http.StatusTooManyRequests:
		f.Code, f.Message, f.exit = "rate_limited", "Registry is rate limited. Wait and inspect the operation before retrying.", ExitUnavailable
	case http.StatusRequestTimeout, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		f.Code, f.Message, f.exit = "registry_unavailable", "Registry did not respond in time or is unavailable.", ExitUnavailable
	default:
		if status >= 300 && status < 400 {
			f.Code, f.Message = "unexpected_redirect", "Registry returned a redirect. Check the configured canonical origin."
		}
	}
	return f
}

// Preserve operator-actionable first-party error distinctions while treating
// arbitrary server error text as untrusted data.
func (f *failure) applyRegistryGuidance(value any, requestPath string) {
	m, ok := value.(map[string]any)
	if !ok {
		return
	}
	if requestPath == "/api/v1/status" && f.Status == http.StatusServiceUnavailable {
		checks := map[string]string{}
		for _, name := range []string{"database", "storage_status"} {
			if state, ok := m[name].(string); ok && (state == "ready" || state == "unavailable") {
				checks[name] = state
			}
		}
		if len(checks) != 0 {
			f.Code, f.Message, f.Checks = "registry_unready", "Inspect the unavailable registry components and their operator logs.", checks
			return
		}
	}
	code, known := m["code"].(string)
	if !known {
		return
	}
	type hint struct {
		status int
		text   string
	}
	guidance := map[string]hint{
		"artifact_verification_failed":      {422, "Check the archive layout, declared sizes and digests, and the namespace signing-key policy."},
		"artifact_attestation_unverified":   {422, "Check the attestation key, subject, document format and admitted archive digest."},
		"deployment_observation_unverified": {422, "Check the published release, exact deployment scope, signer and observation time."},
		"content_conflict":                  {409, "This coordinate already identifies different content. Inspect it and choose a new version if the bytes changed."},
		"contract_unavailable":              {422, "One or both releases have no module contract."},
		"evidence_required":                 {422, "Verify that required evidence matches the candidate digest and remains within its validity interval."},
		"incompatible_comparison":           {422, "Choose two releases of the same module."},
		"invalid_evidence":                  {400, "Check the profile, digests, engine, result, validity interval and allowlisted evidence fields."},
		"invalid_namespace":                 {400, "Check the namespace name and required compatibility profiles."},
		"invalid_reason":                    {400, "Supply a decision reason that meets the operation's requirements."},
		"invalid_search":                    {400, "Use a search term of at most 160 bytes."},
		"invalid_state":                     {409, "The release state cannot accept this operation. Inspect the release first."},
		"invalid_upload":                    {400, "Provide one release manifest and each referenced artifact exactly once."},
		"mirror_sync_suppressed":            {409, "Upstream sync is disabled for this intent. Check the operator policy."},
		"mirror_upstream_missing":           {422, "The exact version or requested platform is missing upstream."},
		"mirror_upstream_unverified":        {422, "Check the approved origins, signed checksums, upstream identity and operator trust."},
		"mirror_upstream_unavailable":       {503, "Upstream delivery is unavailable. Read the mirror intent before retrying."},
		"recovery_trust_required":           {503, "Configure independently verified trust that matches the restored catalog."},
		"recovery_lease_invalid":            {503, "Inspect recovery status and import an eligible checkpoint."},
		"sealed_recovery":                   {409, "This restored catalog accepts only a verified successor checkpoint."},
		"upload_too_large":                  {413, "The upload exceeds the configured request limit. Check the registry's upload limits."},
	}
	if g, available := guidance[code]; available && g.status == f.Status {
		f.Code, f.Message = code, g.text
	}
	if f.Status == http.StatusUnprocessableEntity && code == "evidence_required" && strings.HasSuffix(requestPath, "/promote") {
		items, _ := m["profiles"].([]any)
		for _, raw := range items {
			reason, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := reason["profile"].(string)
			state, _ := reason["reason"].(string)
			if !catalog.ValidNamespace(name) {
				continue
			}
			switch state {
			case "unobserved", "expired", "artifact_mismatch", "observed_failure", "inconclusive", "policy_mismatch":
				f.Profiles = append(f.Profiles, catalog.ProfileBlock{Profile: name, Reason: state})
			}
		}
	}
}
