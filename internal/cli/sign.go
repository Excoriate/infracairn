package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/catalog"
)

func signEvidence(args []string, out, stderr io.Writer) int {
	const syntax = "Usage: infracairn evidence sign --file <summary.json> --artifact <fetched-archive> --key-file <key> --workflow <credential-id> <release-id>"
	flags := recognizer("evidence sign")
	summary := flags.String("file", "", "")
	artifact := flags.String("artifact", "", "")
	keyFile := flags.String("key-file", "", "")
	workflow := flags.String("workflow", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 || !releaseIDPattern.MatchString(flags.Arg(0)) ||
		*summary == "" || *artifact == "" || *keyFile == "" || catalog.ValidateActor(*workflow) != nil || len(*workflow) > 160 {
		return writeFailure(stderr, usage(syntax))
	}
	raw, err := readRegular(*summary, 16<<10, false)
	if err != nil {
		return writeFailure(stderr, usage("Read a regular evidence summary file up to 16 KiB."))
	}
	var e catalog.Evidence
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil {
		return writeFailure(stderr, usage("Evidence summary contains invalid or unsupported fields."))
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) ||
		e.Actor != "" || e.Workflow != "" || e.Signature != "" || e.ObservedDigest != "" ||
		e.ReleaseID != "" && e.ReleaseID != flags.Arg(0) {
		return writeFailure(stderr, usage("Provide one unsigned summary for the requested release."))
	}
	e.ReleaseID = flags.Arg(0)
	digest, err := archiveDigest(*artifact)
	if err != nil || digest != e.Candidate {
		return writeFailure(stderr, usage("The fetched archive does not match candidate_sha256. Check the exact release and artifact bytes."))
	}
	e.ObservedDigest = digest
	e.Workflow = *workflow
	if err := e.ValidateReport(time.Now()); err != nil {
		return writeFailure(stderr, usage("Check the run identity, digests, validity interval, engine, platform and result."))
	}
	keyRaw, err := readRegular(*keyFile, 200, true)
	if err != nil {
		return writeFailure(stderr, usage("Use a private regular key file with restrictive permissions."))
	}
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(keyRaw)))
	if err != nil || len(key) != ed25519.SeedSize {
		return writeFailure(stderr, usage("The key file must contain one unpadded base64url Ed25519 seed."))
	}
	statement, err := catalog.EvidenceStatement(e)
	if err != nil {
		return writeFailure(stderr, usage("Unable to encode compatibility evidence."))
	}
	e.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(key), statement))
	e.Workflow = ""
	return writeJSON(out, stderr, e)
}

func archiveDigest(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return "", errors.New("archive must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !os.SameFile(before, stat) {
		return "", errors.New("archive changed before hashing")
	}
	digest := sha256.New()
	if n, err := io.Copy(digest, f); err != nil || n != stat.Size() {
		return "", errors.New("archive changed during hashing")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func generateEvidenceKey(args []string, out, stderr io.Writer) int {
	const syntax = "Usage: infracairn evidence keygen --out <new-private-file>"
	flags := recognizer("evidence keygen")
	path := flags.String("out", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *path == "" {
		return writeFailure(stderr, usage(syntax))
	}
	private := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(private); err != nil {
		return writeFailure(stderr, usage("Unable to generate an Ed25519 key."))
	}
	key := ed25519.NewKeyFromSeed(private)
	public := key.Public().(ed25519.PublicKey)
	value := base64.RawURLEncoding.EncodeToString(private) + "\n"
	if err := writePrivateFile(*path, value); err != nil {
		return writeFailure(stderr, usage("Cannot write the key. Use a new private file in a writable directory."))
	}
	return writeJSON(out, stderr, map[string]string{"ed25519_public_key": base64.RawURLEncoding.EncodeToString(public)})
}
