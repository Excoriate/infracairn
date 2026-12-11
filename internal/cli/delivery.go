package cli

import "net/url"

func deliveryCheck(args []string) (invocation, *failure) {
	const syntax = "Usage: infracairn delivery check [--os <os> --arch <arch>] <release-id>"
	if len(args) == 0 || args[0] != "check" {
		return invocation{}, usage(syntax)
	}
	flags := recognizer("delivery check")
	os := flags.String("os", "", "")
	arch := flags.String("arch", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 1 || !releaseIDPattern.MatchString(flags.Arg(0)) ||
		(*os == "") != (*arch == "") {
		return invocation{}, usage(syntax)
	}
	id := flags.Arg(0)
	query := url.Values{}
	if *os != "" {
		query.Set("os", *os)
		query.Set("arch", *arch)
	}
	return get("/api/v1/releases/"+id+"/delivery-status", query, func(v any) bool {
		m, ok := v.(map[string]any)
		return ok && m["release_id"] == id && stringFields(v, "state", "verified_at") &&
			arrayField("artifacts", func(artifact any) bool { return stringFields(artifact, "sha256", "filename") })(v)
	}), nil
}
