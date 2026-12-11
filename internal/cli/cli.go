// Package cli implements the InfraCairn management API command line.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
)

// Version is set by the build for distribution artifacts.
var Version = "dev"

const (
	ExitOK          = 0
	ExitRemote      = 1
	ExitUsage       = 2
	ExitAccess      = 3
	ExitNotFound    = 4
	ExitConflict    = 5
	ExitUnavailable = 6
	ExitRejected    = 7
)

const help = `InfraCairn CLI

Usage:
  infracairn [global options] <command> [arguments]

Read:
  search [query]                 Search the visible registry catalog.
  show <release-id>              Inspect a release and visible evidence.
  docs <release-id>              Inspect exact-version module documentation.
  discovery                      Inspect native service discovery on this origin.
  delivery check [--os <os> --arch <arch>] <id>
                                 Verify the admitted artifacts can be read back.
  versions --kind <kind> --namespace <ns> --name <name>
           [--system <system>] [--origin <hostname>]
                                 List visible versions of a package.
  compare <before-id> <after-id>  Compare two releases of one package.
  whoami                         Inspect the active identity and roles.
  audit <namespace>|--system     List visible namespace or system audit events.
  namespace show <namespace>     Inspect an authorized namespace policy.
  status                         Inspect the registry and storage status.
  recovery                       Inspect the authenticated local recovery policy status.
  vcs jobs [job-id]              Inspect GitHub App staging receipts.
  mirror list                    List authorized upstream sync intents.
  mirror status <intent>         Inspect an intent and its current release.
  attest list <id>               List signed provenance and SBOM records.
  attest show <id> <record-id>   Retrieve the exact signed document.
  deployment list <id>           List deployment observations allowed by your scope.
  provider schema --id <id>      List recorded provider schema contexts.
           [--os <os> --arch <arch> --engine <engine> --engine-version <version>]
                                 Request the exact observation for a context.
  provider compare --os <os> --arch <arch> --engine <engine> --engine-version <version>
                   <before-id> <after-id>
                                 Compare provider interfaces in one context.
  constraints explain --file <file>
                                 Explain a supplied provider constraint set locally.

Write:
  attest record --file <signed.json> <id>
  deployment record --file <signed.json> <id>
  provider record-schema --file <envelope.json> <id>
                                 Record an artifact-bound schema observation.
  mirror sync <intent>           Verify upstream artifacts and stage a candidate.
  namespace configure --file <file> <namespace>
                                 Set a namespace configuration.
  publish --manifest <file> [--artifact-dir <directory>]
                                 Stage a candidate. The artifact directory
                                 defaults to the manifest's directory.
  promote --reason <why> <id>     Promote an authorized candidate.
  revoke --reason <why> <id>      Deny delivery of a release.
  deprecate --reason <why> <id>   Set the public deprecation explanation.
  deprecate --clear <id>          Remove the explanation on an active release.
  evidence keygen --out <file>   Create a private workflow key and print its public key.
  evidence sign --file <file> --artifact <fetched-archive>
                --key-file <key> --workflow <credential-id> <id>
                                 Verify archive bytes and sign the local report.
  evidence submit --file <file> <id>
                                 Submit evidence for an exact release.

Other:
  attest sign --document <json> --key-file <key> --namespace <ns> --release-id <id>
              --archive-sha256 <digest> --format <format> [--os <os> --arch <arch>]
  deployment sign --file <unsigned.json> --principal-id <credential-id> --key-file <key>
  auth workload --subject-token-file <file> --out <new-token-file>
                                 Exchange an exact workload identity for a scoped registry token.
  bundle help                     Inspect signed transfer and recovery commands.
  storage help                    Inspect local storage migration commands.
  audit-copy help                 Inspect signed audit backup commands.
  version                         Print the client build version as JSON.
  help                            Print this help.

Global options, before the command:
  --url <origin>          Registry HTTPS origin; defaults to INFRACAIRN_URL.
  --token-file <path>     Read a token from a private file; otherwise use
                          INFRACAIRN_TOKEN. Tokens are never CLI arguments.
  --ca-file <path>        Add private PEM roots for this registry connection.
                          Defaults to INFRACAIRN_CA_FILE when set.
  --allow-http-loopback  Permit HTTP on a literal loopback IP for local use.
  --timeout <duration>   Overall deadline; default 60s.

Success results are one JSON value on stdout. Errors are one JSON object on
stderr. Help is plain text. Mutations with uncertain outcomes include recovery
guidance and are never automatically retried.

Exit codes:
  0 success                 1 unexpected server response
  2 usage or local input    3 authorization refused
  4 resource unavailable    5 conflicting state
  6 transport unavailable or mutation outcome unknown
  7 input or policy rejected
`

var (
	releaseIDPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type globalOptions struct {
	origin        string
	tokenPath     string
	caPath        string
	allowLoopback bool
	timeout       time.Duration
}

type invocation struct {
	method        string
	responseLimit int64
	path          string
	query         url.Values
	body          io.Reader
	mediaType     string
	recovery      string
	validate      func(any) bool
	close         func()
}

type failure struct {
	Code     string                 `json:"code"`
	Message  string                 `json:"message"`
	Status   int                    `json:"status,omitempty"`
	Outcome  string                 `json:"operation_outcome,omitempty"`
	Recovery string                 `json:"recovery,omitempty"`
	Checks   map[string]string      `json:"checks,omitempty"`
	Profiles []catalog.ProfileBlock `json:"profiles,omitempty"`
	exit     int
}

func (f *failure) Error() string { return f.Message }

func writeFailure(w io.Writer, f *failure) int {
	_ = json.NewEncoder(w).Encode(f)
	return f.exit
}

func usage(message string) *failure {
	return &failure{Code: "invalid_input", Message: message, exit: ExitUsage}
}

func recognizer(name string) *flag.FlagSet {
	s := flag.NewFlagSet(name, flag.ContinueOnError)
	s.SetOutput(io.Discard)
	return s
}

// Run executes one CLI invocation without mutating process state or consulting
// environment variables beyond those returned by getenv.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	var opts globalOptions
	flags := recognizer("infracairn")
	flags.StringVar(&opts.origin, "url", getenv("INFRACAIRN_URL"), "")
	flags.StringVar(&opts.tokenPath, "token-file", "", "")
	flags.StringVar(&opts.caPath, "ca-file", getenv("INFRACAIRN_CA_FILE"), "")
	flags.BoolVar(&opts.allowLoopback, "allow-http-loopback", false, "")
	flags.DurationVar(&opts.timeout, "timeout", time.Minute, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return writeHelp(stdout, stderr)
		}
		return writeFailure(stderr, usage("Invalid global options. Run infracairn help."))
	}
	args = flags.Args()
	if len(args) == 0 || args[0] == "help" {
		if len(args) > 1 {
			return writeFailure(stderr, usage("Run infracairn help without additional arguments."))
		}
		return writeHelp(stdout, stderr)
	}
	if len(args) > 1 && (args[1] == "--help" || args[1] == "-h") {
		return writeHelp(stdout, stderr)
	}
	if args[0] == "version" {
		if len(args) != 1 {
			return writeFailure(stderr, usage("Usage: infracairn version"))
		}
		return writeJSON(stdout, stderr, map[string]string{"version": Version})
	}
	if args[0] == "constraints" {
		return explainConstraints(args[1:], stdout, stderr)
	}
	if args[0] == "auth" {
		return exchangeWorkload(ctx, opts, args[1:], stdout, stderr)
	}
	if len(args) > 1 && args[0] == "evidence" && args[1] == "keygen" {
		return generateEvidenceKey(args[2:], stdout, stderr)
	}
	if len(args) > 1 && args[0] == "evidence" && args[1] == "sign" {
		return signEvidence(args[2:], stdout, stderr)
	}
	if opts.timeout <= 0 {
		return writeFailure(stderr, usage("--timeout must be positive."))
	}

	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	client, fail := newClient(opts, getenv)
	if fail != nil {
		return writeFailure(stderr, fail)
	}
	cmd, fail := parseInvocation(ctx, args)
	if fail != nil {
		return writeFailure(stderr, fail)
	}
	if cmd.close != nil {
		defer cmd.close()
	}
	value, fail := client.execute(ctx, cmd)
	if fail != nil {
		return writeFailure(stderr, fail)
	}
	return writeJSON(stdout, stderr, value)
}

func writeHelp(stdout, stderr io.Writer) int {
	if _, err := io.WriteString(stdout, help); err != nil {
		return writeFailure(stderr, &failure{Code: "output_failed", Message: "Cannot write CLI output.", exit: ExitRemote})
	}
	return ExitOK
}

func writeJSON(stdout, stderr io.Writer, value any) int {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return writeFailure(stderr, &failure{Code: "output_failed", Message: "Cannot write CLI output.", exit: ExitRemote})
	}
	return ExitOK
}

func parseInvocation(ctx context.Context, args []string) (invocation, *failure) {
	verb, rest := args[0], args[1:]
	switch verb {
	case "search":
		if len(rest) > 1 || (len(rest) == 1 && len(rest[0]) > 160) {
			return invocation{}, usage("Usage: infracairn search [query]")
		}
		query := url.Values{}
		if len(rest) == 1 {
			query.Set("q", rest[0])
		}
		return get("/api/v1/catalog", query, arrayField("packages", validPackageSummary)), nil
	case "show":
		if len(rest) != 1 || !releaseIDPattern.MatchString(rest[0]) {
			return invocation{}, usage("Usage: infracairn show <release-id>")
		}
		return get("/api/v1/releases/"+rest[0], nil, releaseResult(rest[0])), nil
	case "docs":
		if len(rest) != 1 || !releaseIDPattern.MatchString(rest[0]) {
			return invocation{}, usage("Usage: infracairn docs <release-id>")
		}
		return get("/api/v1/releases/"+rest[0]+"/documentation", nil, func(v any) bool {
			m, ok := v.(map[string]any)
			_, document := m["documentation"].(map[string]any)
			return ok && m["release_id"] == rest[0] && document && stringFields(v, "archive_sha256")
		}), nil
	case "discovery":
		if len(rest) != 0 {
			return invocation{}, usage("Usage: infracairn discovery")
		}
		return get("/.well-known/terraform.json", nil, func(v any) bool {
			m, ok := v.(map[string]any)
			return ok && m["modules.v1"] == "/v1/modules/" && m["providers.v1"] == "/v1/providers/"
		}), nil
	case "delivery":
		return deliveryCheck(rest)
	case "versions":
		return versions(rest)
	case "compare":
		if len(rest) != 2 || !releaseIDPattern.MatchString(rest[0]) || !releaseIDPattern.MatchString(rest[1]) {
			return invocation{}, usage("Usage: infracairn compare <before-id> <after-id>")
		}
		query := url.Values{"before": {rest[0]}, "after": {rest[1]}}
		return get("/api/v1/compare", query, arrayField("changes", func(change any) bool {
			return stringFields(change, "kind", "severity", "subject", "message")
		})), nil
	case "whoami":
		if len(rest) != 0 {
			return invocation{}, usage("Usage: infracairn whoami")
		}
		return get("/api/v1/whoami", nil, func(v any) bool {
			m, ok := v.(map[string]any)
			_, actorOK := m["actor"].(string)
			return ok && actorOK && arrayField("roles", func(role any) bool {
				name, ok := role.(string)
				return ok && name != ""
			})(v)
		}), nil
	case "audit":
		if len(rest) == 1 && rest[0] == "--system" {
			return get("/api/v1/audit/system", nil, auditResult("")), nil
		}
		if len(rest) != 1 || !catalog.ValidNamespace(rest[0]) {
			return invocation{}, usage("Usage: infracairn audit <namespace> | --system")
		}
		return get("/api/v1/namespaces/"+rest[0]+"/audit", nil, auditResult(rest[0])), nil
	case "status":
		if len(rest) != 0 {
			return invocation{}, usage("Usage: infracairn status")
		}
		return get("/api/v1/status", nil, func(v any) bool {
			m, ok := v.(map[string]any)
			return ok && m["database"] == "ready" && m["storage_status"] == "ready" && stringFields(m, "storage")
		}), nil
	case "recovery":
		if len(rest) != 0 {
			return invocation{}, usage("Usage: infracairn recovery")
		}
		return get("/api/v1/recovery", nil, func(v any) bool { return stringFields(v, "state", "mode") }), nil
	case "vcs":
		if len(rest) == 1 && rest[0] == "jobs" {
			return get("/api/v1/vcs/jobs", nil, arrayField("jobs", validVCSJob)), nil
		}
		if len(rest) == 2 && rest[0] == "jobs" && releaseIDPattern.MatchString(rest[1]) {
			return get("/api/v1/vcs/jobs/"+rest[1], nil, validVCSJob), nil
		}
		return invocation{}, usage("Usage: infracairn vcs jobs [job-id]")
	case "namespace":
		return namespace(rest)
	case "mirror":
		return mirrorCommand(rest)
	case "provider":
		return providerCommand(rest)
	case "attest", "deployment":
		return observationCommand(verb, rest)
	case "publish":
		return publish(ctx, rest)
	case "promote", "revoke", "deprecate":
		return lifecycle(verb, rest)
	case "evidence":
		return evidence(rest)
	default:
		return invocation{}, usage("Unknown command. Run infracairn help.")
	}
}

func auditResult(namespace string) func(any) bool {
	return arrayField("events", func(event any) bool {
		e, ok := event.(map[string]any)
		return ok && e["namespace"] == namespace && stringFields(e, "id", "actor", "action", "time")
	})
}

func validVCSJob(value any) bool {
	return stringFields(value, "id", "state", "namespace", "tag", "observed_sha")
}

func get(path string, query url.Values, validate func(any) bool) invocation {
	return invocation{method: http.MethodGet, path: path, query: query, validate: validate}
}

func versions(args []string) (invocation, *failure) {
	s := recognizer("versions")
	kind := s.String("kind", "", "")
	ns := s.String("namespace", "", "")
	name := s.String("name", "", "")
	system := s.String("system", "", "")
	origin := s.String("origin", "", "")
	if err := s.Parse(args); err != nil || len(s.Args()) != 0 ||
		!validAddress(*kind, *ns, *name, *system, *origin) {
		return invocation{}, usage("Use versions --kind module|provider|mirror --namespace <ns> --name <name>. Modules require --system and mirrors require --origin.")
	}
	query := url.Values{"kind": {*kind}, "namespace": {*ns}, "name": {*name}}
	if *system != "" {
		query.Set("system", *system)
	}
	if *origin != "" {
		query.Set("origin", *origin)
	}
	address := readCoordinate(map[string]any{"kind": *kind, "origin": *origin, "namespace": *ns, "name": *name, "system": *system})
	return get("/api/v1/releases", query, arrayField("releases", func(row any) bool {
		release, ok := row.(map[string]any)
		id, _ := release["id"].(string)
		if !ok || !releaseIDPattern.MatchString(id) || !releaseResult(id)(release) {
			return false
		}
		c := readCoordinate(release["manifest"].(map[string]any))
		if !validVersion(c.version) || c.id() != id {
			return false
		}
		c.version = ""
		return c == address
	})), nil
}

func validAddress(kind, ns, name, system, origin string) bool {
	return (catalog.Address{Kind: catalog.Kind(kind), Namespace: ns, Name: name, System: system, Origin: origin}).Validate() == nil
}

func namespace(args []string) (invocation, *failure) {
	const prompt = "Usage: infracairn namespace configure --file <file> <namespace>"
	if len(args) == 2 && args[0] == "show" && catalog.ValidNamespace(args[1]) {
		return get("/api/v1/namespaces/"+args[1], nil, func(v any) bool {
			return namespaceResult(v, args[1])
		}), nil
	}
	if len(args) == 0 || args[0] != "configure" {
		return invocation{}, usage(prompt)
	}
	s := recognizer("namespace configure")
	path := s.String("file", "", "")
	if err := s.Parse(args[1:]); err != nil || *path == "" || s.NArg() != 1 || !catalog.ValidNamespace(s.Arg(0)) {
		return invocation{}, usage(prompt)
	}
	name := s.Arg(0)
	data, err := readRegular(*path, 64<<10, false)
	if err != nil {
		return invocation{}, usage("Cannot read namespace configuration as a regular JSON file up to 64 KiB.")
	}
	v, err := decodeJSON(strings.NewReader(string(data)))
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return invocation{}, usage("Namespace configuration must be a single JSON object.")
	}
	if named, exists := m["name"]; exists && named != name {
		return invocation{}, usage("The namespace in the file must match the namespace argument.")
	}
	return invocation{
		method: http.MethodPut, path: "/api/v1/namespaces/" + name,
		body: strings.NewReader(string(data)), mediaType: "application/json",
		recovery: "Run infracairn namespace show " + name + " and inspect the active policy before repeating the configuration write.",
		validate: func(v any) bool {
			return namespaceResult(v, name)
		},
	}, nil
}

func namespaceResult(value any, name string) bool {
	m, ok := value.(map[string]any)
	_, public := m["public"].(bool)
	return ok && m["name"] == name && public
}

func lifecycle(verb string, args []string) (invocation, *failure) {
	s := recognizer(verb)
	reason := s.String("reason", "", "")
	var clear bool
	if verb == "deprecate" {
		s.BoolVar(&clear, "clear", false, "")
	}
	if err := s.Parse(args); err != nil || s.NArg() != 1 || !releaseIDPattern.MatchString(s.Arg(0)) ||
		(clear && *reason != "") || (!clear && strings.TrimSpace(*reason) == "") || len(*reason) > 2000 {
		example := "Usage: infracairn " + verb + " --reason <why> <release-id>"
		if verb == "deprecate" {
			example += " or infracairn deprecate --clear <release-id>"
		}
		return invocation{}, usage(example)
	}
	id := s.Arg(0)
	body, err := json.Marshal(map[string]string{"reason": *reason})
	if err != nil {
		return invocation{}, usage("Cannot encode decision reason.")
	}
	return invocation{
		method: http.MethodPost, path: "/api/v1/releases/" + id + "/" + verb,
		body: strings.NewReader(string(body)), mediaType: "application/json",
		recovery: releaseRecovery(id), validate: func(v any) bool {
			if !releaseResult(id)(v) {
				return false
			}
			release := v.(map[string]any)
			wantState := "active"
			if verb == "revoke" {
				wantState = "revoked"
			}
			return release["state"] == wantState
		},
	}, nil
}

func evidence(args []string) (invocation, *failure) {
	if len(args) == 0 || args[0] != "submit" {
		return invocation{}, usage("Usage: infracairn evidence submit --file <file> <release-id>")
	}
	s := recognizer("evidence submit")
	path := s.String("file", "", "")
	if err := s.Parse(args[1:]); err != nil || *path == "" || s.NArg() != 1 || !releaseIDPattern.MatchString(s.Arg(0)) {
		return invocation{}, usage("Usage: infracairn evidence submit --file <file> <release-id>")
	}
	data, err := readRegular(*path, 16<<10, false)
	if err != nil {
		return invocation{}, usage("Cannot read evidence as a regular JSON file up to 16 KiB.")
	}
	value, err := decodeJSON(strings.NewReader(string(data)))
	e, isObject := value.(map[string]any)
	if err != nil || !isObject {
		return invocation{}, usage("Evidence must be a single JSON object.")
	}
	candidate, candidateOK := e["candidate_sha256"].(string)
	run, runOK := e["run_id"].(string)
	if !candidateOK || !releaseIDPattern.MatchString(candidate) || !runOK || run == "" {
		return invocation{}, usage("Evidence requires candidate_sha256 and run_id.")
	}
	for key, value := range e {
		switch key {
		case "actor", "workflow":
			return invocation{}, usage("Remove actor and workflow from evidence. The registry takes identity from the credential.")
		case "profile", "candidate_sha256", "prior_sha256", "lock_sha256", "fixture_sha256",
			"engine", "engine_version", "target", "test_kind", "run_id", "result", "observed_at", "expires_at",
			"observed_sha256", "release_id", "signature":
			if _, ok := value.(string); !ok {
				return invocation{}, usage("Evidence fields must be strings. Submit a minimal test summary.")
			}
		default:
			return invocation{}, usage("Evidence contains an unsupported field. Submit a minimal test summary and keep plans, state and logs local.")
		}
	}
	id := s.Arg(0)
	return invocation{
		method: http.MethodPost, path: "/api/v1/releases/" + id + "/evidence",
		body: strings.NewReader(string(data)), mediaType: "application/json",
		recovery: releaseRecovery(id), validate: func(v any) bool {
			result, ok := v.(map[string]any)
			if !ok {
				return false
			}
			_, recorded := result["recorded"].(bool)
			return recorded
		},
	}, nil
}

func releaseRecovery(id string) string {
	return fmt.Sprintf("Run infracairn show %s. Verify the current state and digest before sending another write.", id)
}

func arrayField(key string, validate func(any) bool) func(any) bool {
	return func(v any) bool {
		m, ok := v.(map[string]any)
		rows, isArray := m[key].([]any)
		if !ok || !isArray {
			return false
		}
		for _, row := range rows {
			if !validate(row) {
				return false
			}
		}
		return true
	}
}

func stringFields(value any, fields ...string) bool {
	m, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for _, field := range fields {
		if s, ok := m[field].(string); !ok || s == "" {
			return false
		}
	}
	return true
}

func validPackageSummary(value any) bool {
	m, ok := value.(map[string]any)
	address, addressOK := m["address"].(map[string]any)
	latest, latestOK := m["latest"].(map[string]any)
	_, publicOK := m["public"].(bool)
	if !ok || !addressOK || !latestOK || !publicOK {
		return false
	}
	a := readCoordinate(address)
	a.version, _ = latest["version"].(string)
	id, _ := latest["id"].(string)
	return validAddress(a.kind, a.namespace, a.name, a.system, a.origin) &&
		validVersion(a.version) && releaseIDPattern.MatchString(id) && a.id() == id
}

func releaseResult(expectedID string) func(any) bool {
	return func(v any) bool {
		m, ok := v.(map[string]any)
		manifest, manifestOK := m["manifest"].(map[string]any)
		digest, digestOK := m["manifest_sha256"].(string)
		state, stateOK := m["state"].(string)
		version, versionOK := manifest["version"].(string)
		return ok && manifestOK && digestOK && releaseIDPattern.MatchString(digest) &&
			stateOK && (state == "candidate" || state == "active" || state == "revoked") &&
			versionOK && version != "" && m["id"] == expectedID
	}
}
