package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/bundle"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
)

const bundleHelp = `InfraCairn portable registry bundles

Usage:
  infracairn bundle keygen --key-id ID --out PRIVATE_FILE
  infracairn bundle export --out BUNDLE --signer PRIVATE_FILE
    --registry ID --scope SCOPE --origin HOST --epoch N --namespace NAME
    [--namespace NAME ...] [--release ID ...] [--install-set FILE] [--lease 24h]
  infracairn bundle verify --in BUNDLE --trust TRUST_FILE
  infracairn bundle import --in BUNDLE --trust TRUST_FILE [--data-only]
  infracairn bundle status --trust TRUST_FILE

Export, import and status accept --data-dir, defaulting to INFRACAIRN_DATA_DIR
or data. The normal database and storage environment apply. Secret signing
keys are read only from private files. Keygen prints the public key for the
independently administered trust file.

Export selects active releases from the named namespaces. Repeat --release
to select the exact inventory needed by an install set. A source without an
install-set file exports data for scoped recovery. Import requires --data-only
to activate a bundle without a validated install-set selection.

The trust file pins registry, scope, origin, checkpoint_sha256, minimum_epoch,
and public_keys (key ID to Base64 Ed25519 public key). It optionally specifies
max_policy_age as a duration such as 12h. Compare the signed checkpoint with
independent policy evidence before provisioning its digest and epoch floor.
Success and error outputs are single JSON objects. Help is plain text.
`

var bundleKeyID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

type bundleTrustConfig struct {
	Registry         string            `json:"registry"`
	Scope            string            `json:"scope"`
	Origin           string            `json:"origin"`
	Keys             map[string][]byte `json:"public_keys"`
	CheckpointSHA256 string            `json:"checkpoint_sha256"`
	MinimumEpoch     uint64            `json:"minimum_epoch"`
	MaxPolicyAge     string            `json:"max_policy_age,omitempty"`
}

type bundleSigningKey struct {
	ID      string `json:"key_id"`
	Private []byte `json:"private_key"`
}

type bundleResult struct {
	Operation        string             `json:"operation"`
	Registry         string             `json:"registry"`
	Scope            string             `json:"scope"`
	Origin           string             `json:"origin"`
	Epoch            uint64             `json:"epoch"`
	CheckpointSHA256 string             `json:"checkpoint_sha256"`
	SnapshotSHA256   string             `json:"snapshot_sha256"`
	SignerKeyID      string             `json:"signer_key_id"`
	SignerKeySHA256  string             `json:"signer_key_sha256"`
	Cutoff           time.Time          `json:"cutoff"`
	ExpiresAt        time.Time          `json:"expires_at"`
	Sealed           bool               `json:"sealed"`
	Applied          bool               `json:"applied"`
	InstallSet       *bundle.InstallSet `json:"install_set,omitempty"`
	ReleaseIDs       []string           `json:"release_ids"`
}

type bundleFailure struct {
	code string
	text string
	exit int
}

func (e *bundleFailure) Error() string { return e.text }

func bundleUsage(message string) error {
	return &bundleFailure{"invalid_input", message, cli.ExitUsage}
}

func runBundle(ctx context.Context, args []string, out, stderr io.Writer) int {
	if len(args) == 0 || slices.Contains([]string{"help", "--help", "-h"}, args[0]) ||
		len(args) == 2 && slices.Contains([]string{"--help", "-h"}, args[1]) {
		if _, err := io.WriteString(out, bundleHelp); err != nil {
			return finishBundle(out, stderr, nil, err)
		}
		return cli.ExitOK
	}
	var result any
	var err error
	switch args[0] {
	case "keygen":
		result, err = bundleKeygen(args[1:])
	case "export":
		result, err = bundleExport(ctx, args[1:])
	case "verify", "import":
		result, err = bundleRead(ctx, args[0], args[1:])
	case "status":
		result, err = bundleStatus(ctx, args[1:])
	default:
		err = bundleUsage("Choose keygen, export, verify, import or status. See infracairn bundle help.")
	}
	return finishBundle(out, stderr, result, err)
}

func finishBundle(out, stderr io.Writer, result any, err error) int {
	if err == nil {
		if writeErr := json.NewEncoder(out).Encode(result); writeErr == nil {
			return cli.ExitOK
		}
		err = &bundleFailure{"output_failed", "The operation completed but its result could not be written. Inspect bundle status before retrying an import.", cli.ExitRemote}
	}
	var failure *bundleFailure
	if !errors.As(err, &failure) {
		switch {
		case errors.Is(err, bundle.ErrTrust), errors.Is(err, catalog.ErrRecoveryTrust):
			failure = &bundleFailure{"bundle_trust", "The trusted key, registry, scope, retained origin or checkpoint pin does not authorize this transfer.", cli.ExitAccess}
		case errors.Is(err, bundle.ErrCheckpoint), errors.Is(err, catalog.ErrRecoveryLease):
			failure = &bundleFailure{"bundle_checkpoint", "The policy checkpoint is expired, in the future, stale, revoked or below the trusted epoch floor.", cli.ExitRejected}
		case errors.Is(err, bundle.ErrClosure):
			failure = &bundleFailure{"install_set_incomplete", "The install set has incomplete, incompatible or inconsistent dependencies. Check exact module pins, provider targets and source metadata.", cli.ExitRejected}
		case errors.Is(err, bundle.ErrBlob):
			failure = &bundleFailure{"bundle_artifact", "A required artifact is missing or differs from the signed manifest. Check blob storage and the bundle transfer.", cli.ExitRejected}
		case errors.Is(err, bundle.ErrFormat), errors.Is(err, catalog.ErrRecoveryInput):
			failure = &bundleFailure{"invalid_bundle", "The bundle or selected catalog inventory is incomplete, malformed or unsupported.", cli.ExitRejected}
		case errors.Is(err, catalog.ErrRecoveryReplace), errors.Is(err, catalog.ErrRecoveryReplay),
			errors.Is(err, catalog.ErrRecoverySealed), errors.Is(err, os.ErrExist):
			failure = &bundleFailure{"bundle_conflict", "This path or catalog state conflicts with the operation. Use a fresh sealed receiver or a higher trusted checkpoint on the existing lineage.", cli.ExitConflict}
		case errors.Is(err, os.ErrNotExist), errors.Is(err, catalog.ErrNotFound):
			failure = &bundleFailure{"bundle_not_found", "A required file, namespace or source release is missing.", cli.ExitNotFound}
		default:
			failure = &bundleFailure{"bundle_unavailable", "The local filesystem, catalog or blob operation did not complete. Inspect bundle status before retrying an import.", cli.ExitUnavailable}
		}
	}
	_ = json.NewEncoder(stderr).Encode(map[string]string{"code": failure.code, "message": failure.text})
	return failure.exit
}

func localBundleFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func bundleKeygen(args []string) (any, error) {
	flags := localBundleFlags("keygen")
	id := flags.String("key-id", "", "")
	out := flags.String("out", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !bundleKeyID.MatchString(*id) || *out == "" {
		return nil, bundleUsage("Set --key-id to a valid signing key identifier and --out to a new private file.")
	}
	public, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := writeNewBundleFile(*out, func(w *os.File) error {
		return json.NewEncoder(w).Encode(bundleSigningKey{*id, secret})
	}); err != nil {
		return nil, err
	}
	return map[string]any{"key_id": *id, "public_key": []byte(public)}, nil
}

func readBundleTrust(file string) (bundle.Trust, error) {
	var cfg bundleTrustConfig
	if err := readJSONFile(file, &cfg); err != nil {
		return bundle.Trust{}, bundleUsage("Read --trust from a valid JSON trust file provisioned through the independent policy channel.")
	}
	age := bundle.DefaultLease
	var err error
	if cfg.MaxPolicyAge != "" {
		age, err = time.ParseDuration(cfg.MaxPolicyAge)
		if err != nil || age <= 0 || age > bundle.MaxLease {
			return bundle.Trust{}, bundleUsage("The trust file max_policy_age must be a positive duration of at most seven days.")
		}
	}
	keys := make(map[string]ed25519.PublicKey, len(cfg.Keys))
	for id, public := range cfg.Keys {
		if !bundleKeyID.MatchString(id) || len(public) != ed25519.PublicKeySize {
			return bundle.Trust{}, bundleUsage("Each trusted key needs a valid identifier and Base64 Ed25519 public key.")
		}
		keys[id] = ed25519.PublicKey(public)
	}
	if cfg.Registry == "" || cfg.Scope == "" || cfg.Origin == "" || cfg.MinimumEpoch == 0 ||
		len(cfg.CheckpointSHA256) != 64 || len(cfg.Keys) == 0 {
		return bundle.Trust{}, bundleUsage("The trust file must name the registry, scope, origin, authorized public keys, checkpoint digest and minimum epoch.")
	}
	return bundle.Trust{
		Registry: cfg.Registry, Scope: cfg.Scope, Origin: cfg.Origin, Keys: keys,
		CheckpointSHA256: cfg.CheckpointSHA256, MinimumEpoch: cfg.MinimumEpoch,
		Now: time.Now().UTC(), MaxPolicyAge: age,
	}, nil
}

func catalogRecoveryTrust(t bundle.Trust) catalog.RecoveryTrust {
	keys := make(map[string]string, len(t.Keys))
	for id, key := range t.Keys {
		keys[id] = catalog.Digest(key)
	}
	return catalog.RecoveryTrust{
		Registry: t.Registry, Scope: t.Scope, Origin: t.Origin,
		CheckpointSHA256: t.CheckpointSHA256, MinimumEpoch: t.MinimumEpoch, MaxPolicyAge: t.MaxPolicyAge,
		KeySHA256: keys,
	}
}

func bundleExport(ctx context.Context, args []string) (any, error) {
	flags := localBundleFlags("export")
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "")
	out := flags.String("out", "", "")
	key := flags.String("signer", "", "")
	registry, scope, origin := flags.String("registry", "", ""), flags.String("scope", "", ""), flags.String("origin", "", "")
	epoch, lease := flags.Uint64("epoch", 0, ""), flags.Duration("lease", bundle.DefaultLease, "")
	setFile := flags.String("install-set", "", "")
	var namespaces, releases []string
	flags.Func("namespace", "", func(s string) error { namespaces = append(namespaces, s); return nil })
	flags.Func("release", "", func(s string) error { releases = append(releases, s); return nil })
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *out == "" || *key == "" || *registry == "" ||
		*scope == "" || *origin == "" || *epoch == 0 || *lease <= 0 || *lease > bundle.MaxLease || len(namespaces) == 0 {
		return nil, bundleUsage("Set --out, --signer, --registry, --scope, --origin, a positive --epoch and at least one --namespace.")
	}
	signer, err := loadBundleSigner(*key)
	if err != nil {
		return nil, err
	}
	var set *bundle.InstallSet
	if *setFile != "" {
		set = new(bundle.InstallSet)
		if err := readJSONFile(*setFile, set); err != nil {
			return nil, bundleUsage("The install-set file must use the documented JSON install selection format.")
		}
	}
	db, err := openBundleDB(ctx, *data, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	store, err := openBundleStorage(ctx, *data)
	if err != nil {
		return nil, err
	}
	inventory, err := db.SnapshotRecovery(ctx, catalog.RecoverySelection{Namespaces: namespaces, ReleaseIDs: releases})
	if err != nil {
		return nil, err
	}
	policy, err := bundle.NamespacePolicyDigest(inventory.Namespaces)
	if err != nil {
		return nil, err
	}
	m := bundle.Manifest{
		SchemaVersion: bundle.SchemaVersion, Registry: *registry, Scope: *scope, Origin: *origin,
		Checkpoint: bundle.Checkpoint{
			Registry: *registry, Scope: *scope, Origin: *origin, Epoch: *epoch,
			IssuedAt: inventory.Cutoff, ExpiresAt: inventory.Cutoff.Add(*lease), PolicySHA256: policy,
			AuditSHA256: inventory.AuditSHA256, RevokedRelease: inventory.Revocations,
		},
		Namespaces: inventory.Namespaces, Releases: inventory.Releases, InstallSet: set,
	}
	for _, evidence := range inventory.Evidence {
		m.Evidence = append(m.Evidence, bundle.ReleaseEvidence{ReleaseID: evidence.ReleaseID, Records: evidence.Records})
	}
	// Verify the completed temporary file before publishing its filesystem
	// name. An expired or interrupted export leaves no incomplete destination.
	cp, err := bundle.CheckpointDigest(m.Checkpoint)
	if err != nil {
		return nil, err
	}
	var receipt bundle.Manifest
	if err := writeNewBundleFile(*out, func(f *os.File) error {
		if err := bundle.Export(ctx, f, store, m, signer); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		trust := bundle.Trust{
			Registry: m.Registry, Scope: m.Scope, Origin: m.Origin, CheckpointSHA256: cp, MinimumEpoch: m.Checkpoint.Epoch,
			Keys: map[string]ed25519.PublicKey{signer.KeyID: signer.PrivateKey.Public().(ed25519.PublicKey)},
			Now:  time.Now().UTC(), MaxPolicyAge: bundle.MaxLease,
		}
		var err error
		receipt, err = bundle.Verify(ctx, f, trust)
		if err != nil {
			return err
		}
		trust.Now = time.Now().UTC()
		return trust.CheckpointValid(receipt.Checkpoint)
	}); err != nil {
		return nil, err
	}
	return describeBundle("export", receipt, false, false)
}

func loadBundleSigner(path string) (bundle.Signer, error) {
	file, err := openRegularBundleFile(path)
	if err != nil {
		return bundle.Signer{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return bundle.Signer{}, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return bundle.Signer{}, &bundleFailure{"private_key_permissions", "Use a regular signing-key file readable only by its owner.", cli.ExitAccess}
	}
	var key bundleSigningKey
	const invalid = "The signing-key file must use the private JSON format written by bundle keygen."
	if info.Size() > 4096 {
		return bundle.Signer{}, bundleUsage(invalid)
	}
	d := json.NewDecoder(io.LimitReader(file, 4097))
	d.DisallowUnknownFields()
	if err := d.Decode(&key); err != nil || !bundleKeyID.MatchString(key.ID) || len(key.Private) != ed25519.PrivateKeySize {
		return bundle.Signer{}, bundleUsage(invalid)
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return bundle.Signer{}, bundleUsage(invalid)
	}
	return bundle.Signer{KeyID: key.ID, PrivateKey: ed25519.PrivateKey(key.Private)}, nil
}

func bundleRead(ctx context.Context, operation string, args []string) (any, error) {
	flags := localBundleFlags(operation)
	file := flags.String("in", "", "")
	trustFile := flags.String("trust", "", "")
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "")
	dataOnly := flags.Bool("data-only", false, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *file == "" || *trustFile == "" {
		return nil, bundleUsage("Set --in to a bundle file and --trust to its independent recovery policy file.")
	}
	trust, err := readBundleTrust(*trustFile)
	if err != nil {
		return nil, err
	}
	f, err := openRegularBundleFile(*file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if operation == "verify" {
		m, err := bundle.Verify(ctx, f, trust)
		if err != nil {
			return nil, err
		}
		trust.Now = time.Now().UTC()
		if err := trust.CheckpointValid(m.Checkpoint); err != nil {
			return nil, err
		}
		return describeBundle("verify", m, false, false)
	}

	db, err := openBundleDB(ctx, *data, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	store, err := openBundleStorage(ctx, *data)
	if err != nil {
		return nil, err
	}
	m, err := bundle.Import(ctx, f, store, trust)
	if err != nil {
		return nil, err
	}
	if m.InstallSet == nil && !*dataOnly {
		return nil, bundleUsage("The transfer is a data snapshot. Pass --data-only only when installation closure is outside the recovery scope.")
	}
	result, err := describeBundle("import", m, true, false)
	if err != nil {
		return nil, err
	}
	input := catalog.RecoveryInput{
		State: catalog.RecoveryState{
			Sealed: true, Registry: m.Registry, Scope: m.Scope, Origin: m.Origin,
			Epoch: m.Checkpoint.Epoch, CheckpointSHA256: result.CheckpointSHA256, SnapshotSHA256: result.SnapshotSHA256,
			SignerKeyID: result.SignerKeyID, SignerKeySHA256: result.SignerKeySHA256,
			Cutoff: m.Checkpoint.IssuedAt, ExpiresAt: m.Checkpoint.ExpiresAt, InstallSet: m.InstallSet != nil,
		},
		Namespaces: m.Namespaces, Releases: m.Releases, Revocations: m.Checkpoint.RevokedRelease,
	}
	for _, evidence := range m.Evidence {
		input.Evidence = append(input.Evidence, catalog.RecoveryEvidence{ReleaseID: evidence.ReleaseID, Records: evidence.Records})
	}
	result.Applied, err = db.ApplyRecovery(ctx, input, catalogRecoveryTrust(trust), "local-bundle-operator")
	if err != nil {
		return nil, err
	}
	return result, nil
}

func describeBundle(operation string, m bundle.Manifest, sealed, applied bool) (bundleResult, error) {
	data, err := json.Marshal(m)
	if err != nil {
		return bundleResult{}, err
	}
	checkpoint, err := bundle.CheckpointDigest(m.Checkpoint)
	if err != nil {
		return bundleResult{}, err
	}
	signerID, signerSHA256 := m.VerifiedSigner()
	return bundleResult{
		Operation: operation, Registry: m.Registry, Scope: m.Scope, Origin: m.Origin, Epoch: m.Checkpoint.Epoch,
		CheckpointSHA256: checkpoint, SnapshotSHA256: catalog.Digest(data),
		SignerKeyID: signerID, SignerKeySHA256: signerSHA256,
		Cutoff: m.Checkpoint.IssuedAt, ExpiresAt: m.Checkpoint.ExpiresAt, Sealed: sealed, Applied: applied,
		InstallSet: m.InstallSet, ReleaseIDs: m.ReleaseIDs(),
	}, nil
}

func bundleStatus(ctx context.Context, args []string) (any, error) {
	flags := localBundleFlags("status")
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "")
	trustFile := flags.String("trust", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *trustFile == "" {
		return nil, bundleUsage("Set --trust to the independent policy file for the sealed catalog.")
	}
	trust, err := readBundleTrust(*trustFile)
	if err != nil {
		return nil, err
	}
	db, err := openBundleDB(ctx, *data, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	catalogTrust := catalogRecoveryTrust(trust)
	return db.CheckRecovery(ctx, trust.Origin, &catalogTrust)
}

func openBundleDB(ctx context.Context, dataDir string, create bool) (*catalog.DB, error) {
	driver := env("INFRACAIRN_DATABASE", "sqlite")
	if create {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, err
		}
	}
	if driver == "sqlite" {
		location := filepath.Join(dataDir, "catalog.db")
		if !create {
			info, err := os.Stat(location)
			if err != nil {
				return nil, err
			}
			if !info.Mode().IsRegular() {
				return nil, bundleUsage("The source catalog must be an existing SQLite file.")
			}
		}
		return catalog.Open(ctx, driver, location)
	}
	if driver != "postgres" {
		return nil, bundleUsage("Bundle storage expects sqlite or postgres in INFRACAIRN_DATABASE.")
	}
	location, err := envSecret("INFRACAIRN_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	return catalog.Open(ctx, driver, location)
}

func openBundleStorage(ctx context.Context, dataDir string) (blob.Store, error) {
	connection, err := envSecret("INFRACAIRN_AZURE_CONNECTION_STRING")
	if err != nil {
		return nil, err
	}
	return blob.OpenStore(ctx, blob.Config{
		Backend: env("INFRACAIRN_STORAGE", "filesystem"), Directory: filepath.Join(dataDir, "objects"),
		SpoolDirectory: env("INFRACAIRN_UPLOAD_DIR", filepath.Join(dataDir, "staging")),
		S3Bucket:       os.Getenv("INFRACAIRN_S3_BUCKET"), S3Region: os.Getenv("INFRACAIRN_S3_REGION"),
		S3Endpoint: os.Getenv("INFRACAIRN_S3_ENDPOINT"), S3UsePathStyle: envBool("INFRACAIRN_S3_USE_PATH_STYLE"),
		AzureContainer: os.Getenv("INFRACAIRN_AZURE_CONTAINER"), AzureEndpoint: os.Getenv("INFRACAIRN_AZURE_ENDPOINT"),
		AzureConnectionString: connection,
	})
}

func openRegularBundleFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, bundleUsage("Use a regular bundle file.")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, bundleUsage("The bundle file changed while opening it. Retry with a stable path.")
	}
	return f, nil
}

func writeNewBundleFile(path string, write func(*os.File) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".infracairn-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		return err
	}
	return nil
}
