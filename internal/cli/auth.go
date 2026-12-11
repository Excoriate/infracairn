package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

var compactJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
var bearerValue = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

func exchangeWorkload(ctx context.Context, opts globalOptions, args []string, out, stderr io.Writer) int {
	const syntax = "Usage: infracairn auth workload --subject-token-file <private-file> --out <new-token-file>"
	if len(args) == 0 || args[0] != "workload" || opts.tokenPath != "" || opts.timeout <= 0 {
		return writeFailure(stderr, usage(syntax))
	}
	flags := recognizer("auth workload")
	source := flags.String("subject-token-file", "", "")
	target := flags.String("out", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *source == "" || *target == "" {
		return writeFailure(stderr, usage(syntax))
	}
	raw, err := readRegular(*source, (24<<10)+2, true)
	subject := strings.TrimSpace(string(raw))
	if err != nil || len(subject) > 24<<10 || !compactJWT.MatchString(subject) {
		return writeFailure(stderr, usage("Use a private regular file containing one signed workload token up to 24 KiB."))
	}
	if _, err := os.Lstat(*target); !errors.Is(err, os.ErrNotExist) {
		return writeFailure(stderr, usage("The output must name a new private token file."))
	}
	client, f := newClient(opts, func(string) string { return "" })
	if f != nil {
		return writeFailure(stderr, f)
	}
	body, _ := json.Marshal(map[string]string{"subject_token": subject})
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	value, f := client.execute(ctx, invocation{method: http.MethodPost, path: "/api/v1/auth/workload",
		body: bytes.NewReader(body), mediaType: "application/json",
		validate: func(value any) bool {
			m, ok := value.(map[string]any)
			token, tokenOK := m["access_token"].(string)
			expiry, expiresOK := m["expires_at"].(string)
			expires, err := time.Parse(time.RFC3339Nano, expiry)
			return ok && tokenOK && expiresOK && !containsToken(value, subject) &&
				m["token_type"] == "Bearer" && len(token) <= 8192 && bearerValue.MatchString(token) &&
				err == nil && expires.After(time.Now())
		}})
	if f != nil {
		return writeFailure(stderr, f)
	}
	received := value.(map[string]any)
	if err := writePrivateFile(*target, received["access_token"].(string)+"\n"); err != nil {
		return writeFailure(stderr, &failure{Code: "credential_file_failed",
			Message: "The exchange returned a credential but could not save it to a new private file.", exit: ExitRemote})
	}
	return writeJSON(out, stderr, map[string]string{
		"token_type": "Bearer", "expires_at": received["expires_at"].(string),
	})
}

func writePrivateFile(path, contents string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(contents)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
