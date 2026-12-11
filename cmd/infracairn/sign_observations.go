package main

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/Excoriate/infracairn/internal/adoption"
	"github.com/Excoriate/infracairn/internal/attestation"
	"github.com/Excoriate/infracairn/internal/cli"
)

func signObservation(kind string, args []string, out, stderr io.Writer) int {
	var value any
	var err error
	if kind == "attest" {
		value, err = signAttestation(args)
	} else {
		value, err = signDeployment(args)
	}
	if err == nil {
		if json.NewEncoder(out).Encode(value) == nil {
			return cli.ExitOK
		}
		err = &bundleFailure{"output_failed", "The signed document could not be written.", cli.ExitRemote}
	}
	var invalid *bundleFailure
	if !errors.As(err, &invalid) {
		invalid = &bundleFailure{"observation_signing_refused",
			"Check the private key file, observation schema and exact artifact identity.", cli.ExitRejected}
	}
	_ = json.NewEncoder(stderr).Encode(map[string]string{"code": invalid.code, "message": invalid.text})
	return invalid.exit
}

func signAttestation(args []string) (attestation.Submission, error) {
	flags := localBundleFlags("attest sign")
	document := flags.String("document", "", "")
	key := flags.String("key-file", "", "")
	var submission attestation.Submission
	var format string
	flags.StringVar(&format, "format", "", "")
	flags.StringVar(&submission.Namespace, "namespace", "", "")
	flags.StringVar(&submission.ReleaseID, "release-id", "", "")
	flags.StringVar(&submission.ArchiveSHA256, "archive-sha256", "", "")
	flags.StringVar(&submission.OS, "os", "", "")
	flags.StringVar(&submission.Arch, "arch", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *document == "" || *key == "" {
		return submission, bundleUsage("Provide a document, format, private key and exact artifact identity. See infracairn help.")
	}
	file, err := openRegularBundleFile(*document)
	if err != nil {
		return submission, err
	}
	defer file.Close()
	signer, err := loadBundleSigner(*key)
	if err != nil {
		return submission, err
	}
	submission.Format, submission.KeyID = attestation.Format(format), signer.KeyID
	submission.Document, err = io.ReadAll(io.LimitReader(file, attestation.MaxDocumentBytes+1))
	if err != nil {
		return submission, err
	}
	return attestation.Sign(submission, signer.PrivateKey)
}

func signDeployment(args []string) (adoption.Report, error) {
	flags := localBundleFlags("deployment sign")
	file := flags.String("file", "", "")
	key := flags.String("key-file", "", "")
	principalID := flags.String("principal-id", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *file == "" || *key == "" || *principalID == "" {
		return adoption.Report{}, bundleUsage("Provide an unsigned deployment report, private key and authorized credential ID.")
	}
	input, err := openRegularBundleFile(*file)
	if err != nil {
		return adoption.Report{}, err
	}
	defer input.Close()
	report, err := adoption.DecodeReport(input)
	if err != nil || report.Signature != "" {
		return adoption.Report{}, adoption.ErrFormat
	}
	signer, err := loadBundleSigner(*key)
	if err != nil {
		return adoption.Report{}, err
	}
	return adoption.Sign(report, *principalID, signer.PrivateKey)
}

func tryLocalObservationCommand(args []string, out, stderr io.Writer) (int, bool) {
	if len(args) < 2 || args[1] != "sign" || (args[0] != "attest" && args[0] != "deployment") {
		return 0, false
	}
	return signObservation(args[0], args[2:], out, stderr), true
}
