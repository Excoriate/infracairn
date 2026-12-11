package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/auditcopy"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
)

const auditCopyHelp = `InfraCairn audit snapshots

  infracairn audit-copy export --registry ID --namespaces NS[,NS...] [--system]
                        --signer PRIVATE_FILE --out NEW_FILE [--data-dir DIR]
  infracairn audit-copy verify --in ARCHIVE --trust TRUST_FILE
  infracairn audit-copy import --in ARCHIVE --trust TRUST_FILE --out NEW_FILE
  infracairn audit-copy inspect --in ARCHIVE --trust TRUST_FILE --out NEW_JSONL

Use --system to include system events. Supply namespaces, system events, or both.
Trust must be delivered independently from the archive. Import preserves the
verified stream for offline use. It does not update the live catalog.
`

func runAuditCopy(ctx context.Context, args []string, out, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		if _, err := io.WriteString(out, auditCopyHelp); err != nil {
			return finishAuditCopy(out, stderr, auditcopy.Manifest{}, err)
		}
		return cli.ExitOK
	}
	var result auditcopy.Manifest
	var err error
	if args[0] == "export" {
		result, err = exportAuditCopy(ctx, args[1:])
	} else {
		result, err = readAuditCopy(ctx, args[0], args[1:])
	}
	return finishAuditCopy(out, stderr, result, err)
}

func exportAuditCopy(ctx context.Context, args []string) (auditcopy.Manifest, error) {
	flags := localBundleFlags("audit-copy export")
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "")
	registry := flags.String("registry", "", "")
	selection := flags.String("namespaces", "", "")
	system := flags.Bool("system", false, "")
	key := flags.String("signer", "", "")
	out := flags.String("out", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *registry == "" ||
		(*selection == "" && !*system) || *key == "" || *out == "" {
		return auditcopy.Manifest{}, bundleUsage("Provide registry ID, explicit named or system scopes, a private signing key, and a new output file.")
	}
	var scopes []string
	if *system {
		scopes = append(scopes, "")
	}
	if *selection != "" {
		for _, scope := range strings.Split(*selection, ",") {
			if !catalog.ValidNamespace(scope) {
				return auditcopy.Manifest{}, bundleUsage("Use comma-separated namespaces, with --system for system events.")
			}
			scopes = append(scopes, scope)
		}
	}
	slices.Sort(scopes)
	signer, err := loadBundleSigner(*key)
	if err != nil {
		return auditcopy.Manifest{}, err
	}
	db, err := openBundleDB(ctx, *data, false)
	if err != nil {
		return auditcopy.Manifest{}, err
	}
	defer db.Close()
	var manifest auditcopy.Manifest
	err = writeNewBundleFile(*out, func(output *os.File) error {
		err := db.AuditCheckpoint(ctx, scopes, func(cutoff time.Time, walk func(func(catalog.Event) error) error) error {
			selector := auditcopy.Selection{Registry: *registry, Namespaces: scopes, Cutoff: cutoff}
			source := func(_ context.Context, write func(auditcopy.Event) error) error {
				return walk(func(event catalog.Event) error { return write(auditcopy.Event(event)) })
			}
			var err error
			manifest, err = auditcopy.Export(ctx, output, selector, source,
				auditcopy.Signer{KeyID: signer.KeyID, PrivateKey: signer.PrivateKey})
			return err
		})
		if err != nil {
			return err
		}
		if _, err := output.Seek(0, io.SeekStart); err != nil {
			return err
		}
		_, err = auditcopy.Verify(ctx, output, auditcopy.Trust{Registry: manifest.Registry, Namespaces: manifest.Namespaces,
			CheckpointSHA256: manifest.CheckpointSHA256(),
			Keys:             map[string]ed25519.PublicKey{signer.KeyID: signer.PrivateKey.Public().(ed25519.PublicKey)}})
		return err
	})
	return manifest, err
}

func readAuditCopy(ctx context.Context, action string, args []string) (auditcopy.Manifest, error) {
	flags := localBundleFlags("audit-copy " + action)
	file := flags.String("in", "", "")
	trustFile := flags.String("trust", "", "")
	out := flags.String("out", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *file == "" || *trustFile == "" {
		return auditcopy.Manifest{}, bundleUsage("Provide an archive and its independently supplied trust file.")
	}
	if action != "verify" && action != "import" && action != "inspect" || (*out == "") != (action == "verify") {
		return auditcopy.Manifest{}, bundleUsage("Use verify, import, or inspect. Import and inspect need a new output path.")
	}
	var trust auditcopy.Trust
	if err := readJSONFile(*trustFile, &trust); err != nil {
		return auditcopy.Manifest{}, bundleUsage("Read the expected registry, scope, checkpoint and public keys from a JSON trust file.")
	}
	archive, err := openRegularBundleFile(*file)
	if err != nil {
		return auditcopy.Manifest{}, err
	}
	defer archive.Close()
	switch action {
	case "verify":
		return auditcopy.Verify(ctx, archive, trust)
	case "import":
		return auditcopy.Import(ctx, archive, *out, trust)
	}
	var manifest auditcopy.Manifest
	err = writeNewBundleFile(*out, func(file *os.File) error {
		encoder := json.NewEncoder(file)
		var err error
		manifest, err = auditcopy.Inspect(ctx, archive, trust, func(e auditcopy.Event) error { return encoder.Encode(e) })
		return err
	})
	return manifest, err
}

func finishAuditCopy(out, stderr io.Writer, manifest auditcopy.Manifest, err error) int {
	if err == nil {
		receipt := map[string]any{"manifest": manifest, "checkpoint_sha256": manifest.CheckpointSHA256()}
		if json.NewEncoder(out).Encode(receipt) == nil {
			return cli.ExitOK
		}
		err = &bundleFailure{"output_failed", "The operation completed but could not report its receipt.", cli.ExitRemote}
	}
	var problem *bundleFailure
	if !errors.As(err, &problem) {
		switch {
		case errors.Is(err, auditcopy.ErrTrust), errors.Is(err, auditcopy.ErrMarker):
			problem = &bundleFailure{"audit_trust_refused", "The archive does not match independent trust. Check its registry, scope, checkpoint and authorized key.", cli.ExitAccess}
		case errors.Is(err, auditcopy.ErrFormat), errors.Is(err, auditcopy.ErrDigest):
			problem = &bundleFailure{"audit_integrity_failure", "Archive structure or event integrity failed verification.", cli.ExitRejected}
		case errors.Is(err, auditcopy.ErrConflict), errors.Is(err, os.ErrExist):
			problem = &bundleFailure{"audit_output_conflict", "Choose a new destination or verify the already preserved archive.", cli.ExitConflict}
		default:
			problem = &bundleFailure{"audit_transfer_unavailable", "Inspect the local catalog and file paths before retrying.", cli.ExitUnavailable}
		}
	}
	_ = json.NewEncoder(stderr).Encode(map[string]string{"code": problem.code, "message": problem.text})
	return problem.exit
}
