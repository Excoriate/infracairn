package main

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/ingest"
)

const (
	packages             = 1000
	versions             = 10
	packagesPerNamespace = 50
	publicPackages       = packages - packagesPerNamespace
	packageVersions      = packages * versions
)

type fixture struct {
	template catalog.Manifest
}

func packageName(index int) string { return fmt.Sprintf("service-%04d", index) }

func packageNamespace(index int) string {
	return fmt.Sprintf("team-%02d", index/packagesPerNamespace)
}

func group(index int) string { return fmt.Sprintf("fixture-group-%03d", index/5) }

func (f fixture) manifest(index, version int) catalog.Manifest {
	m := f.template
	m.Namespace = packageNamespace(index)
	m.Name = packageName(index)
	m.Version = fmt.Sprintf("1.0.%d", version)
	m.Title = "Application infrastructure for " + m.Name
	m.Summary = "Network, logging, runtime policy, and environment defaults. " + group(index)
	if index%2 == 0 {
		m.Summary += " landing-zone"
	}
	return m
}

func archiveBytes() ([]byte, error) {
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	readme, err := writer.Create("README.md")
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(readme, `# Baseline application infrastructure

This module describes the application environment interface. The environment
label is visible in operational metadata. The platform team uses tags for
ownership, spend reporting and service routing. Use the same input values across
the application and network deployment. Review output sensitivity before
exporting a value from a surrounding configuration.

The interface supports explicit naming, rollout configuration, workload
capacity and tagging. A caller can use the examples in the service catalog
to choose variables for each environment.
`); err != nil {
		return nil, err
	}
	config, err := writer.Create("main.tf")
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"environment", "owner", "region", "network", "application", "repository", "cost_code", "security_zone", "deployment_tier", "diagnostics", "routing", "platform"} {
		if _, err := fmt.Fprintf(config, "variable %q {\n type = string\n description = %q\n}\n", name, "Configuration value supplied by the owning platform team."); err != nil {
			return nil, err
		}
	}
	for _, variable := range []string{"environment", "application", "network"} {
		if _, err := fmt.Fprintf(config, "output %q {\n value = var.%s\n}\n", variable, variable); err != nil {
			return nil, err
		}
	}
	err = writer.Close()
	return out.Bytes(), err
}

func seed(ctx context.Context, data string) (fixture, error) {
	store, err := blob.OpenStore(ctx, blob.Config{Directory: filepath.Join(data, "objects")})
	if err != nil {
		return fixture{}, err
	}
	archive, err := archiveBytes()
	if err != nil {
		return fixture{}, err
	}
	file := filepath.Join(data, "seed.zip")
	if err := os.WriteFile(file, archive, 0o600); err != nil {
		return fixture{}, err
	}
	defer os.Remove(file)
	manifest := catalog.Manifest{
		Address: catalog.Address{Kind: catalog.Module, Namespace: "fixture", Name: "service", System: "aws"},
		Version: "1.0.0",
		Archive: &catalog.Artifact{Filename: "module.zip", SHA256: catalog.Digest(archive), Size: int64(len(archive))},
	}
	manifest, err = ingest.Prepare(ctx, manifest, map[string]ingest.Input{
		manifest.Archive.Filename: {Path: file, Size: int64(len(archive))},
	}, store)
	if err != nil {
		return fixture{}, err
	}
	result := fixture{template: manifest}
	dsn := filepath.Join(data, "catalog.db")
	db, err := catalog.Open(ctx, "sqlite", dsn)
	if err != nil {
		return fixture{}, err
	}
	if err := errors.Join(seedCatalog(ctx, db, result), db.Close()); err != nil {
		return fixture{}, err
	}
	if err := verifyFixture(ctx, dsn); err != nil {
		return fixture{}, err
	}
	return result, nil
}

func seedCatalog(ctx context.Context, db *catalog.DB, f fixture) error {
	const actor = "benchmark-fixture"
	for index := 0; index < packages; index += packagesPerNamespace {
		ns := catalog.Namespace{Name: packageNamespace(index), Public: index < publicPackages}
		if err := db.ConfigureNamespace(ctx, ns, actor); err != nil {
			return err
		}
	}
	for index := range packages {
		for version := range versions {
			manifest := f.manifest(index, version)
			release, created, err := db.Stage(ctx, manifest, actor)
			if err != nil || !created {
				return fmt.Errorf("seed %s/%s: created=%t: %w", manifest.Name, manifest.Version, created, err)
			}
			if _, err := db.Promote(ctx, release.ID, actor, "Synthetic performance data."); err != nil {
				return fmt.Errorf("activate %s/%s: %w", manifest.Name, manifest.Version, err)
			}
		}
	}
	return nil
}

func verifyFixture(ctx context.Context, dsn string) error {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	var count, coordinates, active, public, namespaces int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT coordinate),
		SUM(CASE WHEN r.state = 'active' THEN 1 ELSE 0 END),
		SUM(CASE WHEN n.public = TRUE THEN 1 ELSE 0 END),
		COUNT(DISTINCT r.namespace)
		FROM releases r JOIN namespaces n ON n.name = r.namespace`).
		Scan(&count, &coordinates, &active, &public, &namespaces)
	if err != nil {
		return err
	}
	if count != packageVersions || coordinates != packages || active != packageVersions ||
		public != publicPackages*versions || namespaces != packages/packagesPerNamespace {
		return fmt.Errorf("unexpected persisted fixture: releases=%d packages=%d active=%d public=%d namespaces=%d",
			count, coordinates, active, public, namespaces)
	}
	return nil
}
