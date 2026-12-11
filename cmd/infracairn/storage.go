package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/cli"
	"github.com/Excoriate/infracairn/internal/migrate"
)

const storageHelp = `InfraCairn storage migration

  infracairn storage status [--data-dir DIR]
  infracairn storage plan --source CONFIG --destination CONFIG [--data-dir DIR]
  infracairn storage copy --source CONFIG --destination CONFIG --plan PLAN
  infracairn storage freeze --source CONFIG --destination CONFIG [--data-dir DIR]
  infracairn storage cutover --source CONFIG --destination CONFIG --plan PLAN --fence ID [--data-dir DIR]
  infracairn storage rollback --source CONFIG --destination CONFIG --plan PLAN --fence ID [--data-dir DIR]
  infracairn storage thaw --active CONFIG --fence ID [--data-dir DIR]

Commands run locally with the operator's catalog and storage access. Endpoint
configuration is JSON. Review docs/storage-migration.md before cutover.
`

func runStorage(ctx context.Context, args []string, out, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		if _, err := io.WriteString(out, storageHelp); err != nil {
			return finishStorage(out, stderr, nil, err)
		}
		return cli.ExitOK
	}
	result, err := storageOperation(ctx, args[0], args[1:])
	return finishStorage(out, stderr, result, err)
}

func storageOperation(ctx context.Context, action string, args []string) (any, error) {
	flags := localBundleFlags("storage " + action)
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "")
	srcFile := flags.String("source", "", "")
	dstFile := flags.String("destination", "", "")
	activeFile := flags.String("active", "", "")
	planFile := flags.String("plan", "", "")
	fence := flags.String("fence", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return nil, bundleUsage("Check arguments with infracairn storage help.")
	}
	valid := false
	pair := *srcFile != "" && *dstFile != "" && *activeFile == ""
	switch action {
	case "status":
		valid = *srcFile == "" && *dstFile == "" && *activeFile == "" && *planFile == "" && *fence == ""
	case "plan", "freeze":
		valid = pair && *planFile == "" && *fence == ""
	case "copy":
		valid = pair && *planFile != "" && *fence == ""
	case "cutover", "rollback":
		valid = pair && *planFile != "" && *fence != ""
	case "thaw":
		valid = *srcFile == "" && *dstFile == "" && *activeFile != "" && *planFile == "" && *fence != ""
	}
	if !valid {
		return nil, bundleUsage("Check the operation's required flags with infracairn storage help.")
	}

	var plan migrate.Plan
	if *planFile != "" {
		file, err := openRegularBundleFile(*planFile)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		if plan, err = migrate.DecodePlan(file); err != nil {
			return nil, err
		}
	}
	staging := env("INFRACAIRN_UPLOAD_DIR", filepath.Join(*data, "staging"))
	if action == "status" || action == "thaw" {
		return storageStatusOrThaw(ctx, action, *data, staging, *activeFile, *fence)
	}
	source, sourceID, err := migrationBackend(ctx, *srcFile, staging)
	if err != nil {
		return nil, err
	}
	destination, destinationID, err := migrationBackend(ctx, *dstFile, staging)
	if err != nil {
		return nil, err
	}
	if sourceID == destinationID {
		return nil, migrate.ErrEndpoints
	}
	if *planFile != "" {
		if err := plan.CheckEndpoints(sourceID, destinationID); err != nil {
			return nil, err
		}
	}
	if action == "copy" {
		return migrate.Copy(ctx, plan, source, destination)
	}

	db, err := openBundleDB(ctx, *data, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	probe := &migrate.Object{Digest: catalog.Digest([]byte(storageProbeContent)), Size: int64(len(storageProbeContent))}
	const actor = "local-storage-operator"
	switch action {
	case "plan":
		ctx = catalog.WithMigrationStore(ctx, sourceID)
		if err := db.CheckMigrationStore(ctx); err != nil {
			return nil, err
		}
		inventory, err := db.MigrationSnapshot(ctx, probe)
		if err != nil {
			return nil, err
		}
		return migrate.NewPlan(sourceID, destinationID, inventory)
	case "freeze":
		return db.FreezeMigration(ctx, sourceID, destinationID, actor)
	}
	verifyStore := destination
	if action == "rollback" {
		verifyStore = source
	}
	if _, err := migrate.VerifyFrozen(ctx, plan, verifyStore, func(ctx context.Context) (migrate.FrozenInventory, error) {
		return db.MigrationFrozenInventory(ctx, *fence, probe)
	}); err != nil {
		return nil, err
	}
	if action == "rollback" {
		return db.RollbackMigration(ctx, *fence, plan, probe, actor)
	}
	return db.CutoverMigration(ctx, *fence, plan, probe, actor)
}

func storageStatusOrThaw(ctx context.Context, action, data, staging, activeFile, fence string) (any, error) {
	db, err := openBundleDB(ctx, data, false)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if action == "status" {
		return db.MigrationStatus(ctx)
	}
	_, id, err := migrationBackend(ctx, activeFile, staging)
	if err != nil {
		return nil, err
	}
	return db.ThawMigration(ctx, fence, id, "local-storage-operator")
}

func migrationBackend(ctx context.Context, path, staging string) (blob.Store, string, error) {
	cfg, err := loadStorageConfig(path, staging)
	if err != nil {
		return nil, "", err
	}
	store, err := blob.OpenStore(ctx, cfg)
	if err != nil {
		return nil, "", err
	}
	id, err := blob.LocationID(store)
	return store, id, err
}

func finishStorage(out, stderr io.Writer, result any, err error) int {
	if err == nil {
		if json.NewEncoder(out).Encode(result) == nil {
			return cli.ExitOK
		}
		err = &bundleFailure{"output_failed", "Inspect storage status before repeating an operation.", cli.ExitRemote}
	}
	var failure *bundleFailure
	if !errors.As(err, &failure) {
		switch {
		case errors.Is(err, migrate.ErrPlan), errors.Is(err, migrate.ErrEndpoints), errors.Is(err, catalog.ErrMigrationInput):
			failure = &bundleFailure{"invalid_storage_plan", "Check the plan and the actual source and destination configurations.", cli.ExitUsage}
		case errors.Is(err, migrate.ErrInventoryChanged):
			failure = &bundleFailure{"storage_inventory_changed", "Prepare a fresh plan from the catalog under the existing publication fence.", cli.ExitConflict}
		case errors.Is(err, catalog.ErrMigrationFence), errors.Is(err, catalog.ErrMigrationStore),
			errors.Is(err, catalog.ErrMigrationFrozen), errors.Is(err, migrate.ErrFence):
			failure = &bundleFailure{"storage_fence_conflict", "Inspect storage status and confirm the active backend and current publication fence.", cli.ExitConflict}
		case errors.Is(err, blob.ErrIntegrity):
			failure = &bundleFailure{"storage_integrity_failure", "A storage object failed exact verification. Resolve the integrity failure before cutover.", cli.ExitRejected}
		default:
			failure = &bundleFailure{"storage_unavailable", "Inspect the catalog and both storage backends, then read storage status before retrying.", cli.ExitUnavailable}
		}
	}
	_ = json.NewEncoder(stderr).Encode(map[string]string{"code": failure.code, "message": failure.text})
	return failure.exit
}
