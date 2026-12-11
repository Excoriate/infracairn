package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/access"
	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/httpapi"
	"github.com/Excoriate/infracairn/internal/identity"
	"github.com/Excoriate/infracairn/internal/mirrorsync"
)

func serve(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := flags.String("listen", env("INFRACAIRN_LISTEN", "127.0.0.1:8080"), "HTTP listen address")
	public := flags.String("public-url", os.Getenv("INFRACAIRN_PUBLIC_URL"), "canonical registry HTTPS origin")
	data := flags.String("data-dir", env("INFRACAIRN_DATA_DIR", "data"), "catalog, staging and local artifact directory")
	web := flags.String("web-root", env("INFRACAIRN_WEB_ROOT", "web/dist"), "built registry web application")
	allowLocal := flags.Bool("allow-http-loopback", envBool("INFRACAIRN_ALLOW_HTTP_LOOPBACK"), "allow loopback HTTP for local development")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve accepts flags only")
	}
	if *public == "" {
		if !*allowLocal {
			return errors.New("configure INFRACAIRN_PUBLIC_URL as the public HTTPS origin")
		}
		_, port, err := net.SplitHostPort(*listen)
		if err != nil {
			return errors.New("set a loopback host and port for local development")
		}
		*public = "http://127.0.0.1:" + port
	}
	if err := os.MkdirAll(*data, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	staging := env("INFRACAIRN_UPLOAD_DIR", filepath.Join(*data, "staging"))
	if err := os.MkdirAll(staging, 0700); err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}

	local := *allowLocal && strings.HasPrefix(*public, "http://")
	seal, err := signingSeal(*data, local)
	if err != nil {
		return err
	}
	auth, err := registryIdentity()
	if err != nil {
		return err
	}
	attestationKeys, adoptionPolicy, err := observationConfig(*public)
	if err != nil {
		return err
	}
	var recoveryTrust *catalog.RecoveryTrust
	if file := os.Getenv("INFRACAIRN_RECOVERY_TRUST_FILE"); file != "" {
		trust, err := readBundleTrust(file)
		if err != nil {
			return errors.New("invalid independent recovery trust configuration")
		}
		converted := catalogRecoveryTrust(trust)
		recoveryTrust = &converted
	}
	keys := map[string][]string{}
	if file := os.Getenv("INFRACAIRN_TRUSTED_KEYS_FILE"); file != "" {
		if err := readJSONFile(file, &keys); err != nil {
			return fmt.Errorf("read trusted signing-key configuration: %w", err)
		}
	}

	start, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var federation *identity.Service
	browserOIDC := false
	if file := os.Getenv("INFRACAIRN_IDENTITY_FILE"); file != "" {
		var cfg identity.Config
		if err := readJSONFile(file, &cfg); err != nil {
			return fmt.Errorf("read federated identity configuration: %w", err)
		}
		if cfg.Browser != nil {
			browserOIDC = true
			expected := strings.TrimRight(*public, "/") + "/auth/oidc/callback"
			if cfg.Browser.RedirectURL != expected || !strings.HasPrefix(expected, "https://") {
				return errors.New("OIDC browser redirect must be the configured HTTPS registry origin followed by /auth/oidc/callback")
			}
		}
		federation, err = identity.New(start, cfg, nil)
		if err != nil {
			return errors.New("federated identity startup failed; verify configured issuer, approved endpoint origins and bindings")
		}
	}

	driver := env("INFRACAIRN_DATABASE", "sqlite")
	var dsn string
	if driver == "sqlite" {
		dsn = filepath.Join(*data, "catalog.db")
	} else {
		dsn, err = envSecret("INFRACAIRN_DATABASE_URL")
		if err != nil {
			return err
		}
	}
	db, err := catalog.Open(start, driver, dsn)
	if err != nil {
		return fmt.Errorf("catalog initialization failed for %s; check the database endpoint and effective grants (%T)", driver, err)
	}
	defer db.Close()
	storageConfig, err := runtimeStorageConfig(*data, staging)
	if err != nil {
		return err
	}
	storage := storageConfig.Backend
	store, err := blob.OpenStore(start, storageConfig)
	if err != nil {
		return fmt.Errorf("cannot configure %s storage; check backend and identity settings (%T)", storage, err)
	}
	storageID, err := blob.LocationID(store)
	if err != nil {
		return err
	}
	if err := db.BindMigrationStore(start, storageID); err != nil {
		return fmt.Errorf("storage binding failed; inspect infracairn storage status and use the registered active backend (%w)", err)
	}
	ctx = catalog.WithMigrationStore(ctx, storageID)
	probeDigest := catalog.Digest([]byte(storageProbeContent))
	if err := store.Put(start, probeDigest, strings.NewReader(storageProbeContent), int64(len(storageProbeContent))); err != nil {
		return fmt.Errorf("storage preflight failed for %s; check permissions and readability at configured endpoint (%T)", storage, err)
	}
	state, err := db.Recovery(start)
	if err != nil {
		return fmt.Errorf("cannot read the catalog recovery mode (%T)", err)
	}
	var mirrors *mirrorsync.Service
	if file := os.Getenv("INFRACAIRN_MIRROR_INTENTS_FILE"); file != "" {
		if state.Sealed || recoveryTrust != nil {
			return errors.New("disable upstream mirror sync to serve a sealed recovery catalog")
		}
		var intents []mirrorsync.Intent
		if err := readJSONFile(file, &intents); err != nil {
			return errors.New("invalid mirror sync intent configuration")
		}
		mirrors, err = mirrorsync.New(mirrorsync.Config{DB: db, Blobs: store, Intents: intents})
		if err != nil {
			return fmt.Errorf("mirror sync startup failed: %w", err)
		}
	}
	github, closeGithub, err := configureGitHub(start, driver, dsn, staging, db, store, state.Sealed || recoveryTrust != nil)
	if err != nil {
		return err
	}
	defer closeGithub()

	var ui fs.FS
	if _, err := os.Stat(filepath.Join(*web, "index.html")); err == nil {
		ui = os.DirFS(*web)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	handler, err := httpapi.New(httpapi.Config{DB: db, Blobs: store, Auth: auth, Seal: seal, BaseURL: *public,
		AllowLocalHTTP: *allowLocal, Web: ui, Logger: logger, UploadDir: staging, Storage: storage,
		TrustedKeys: keys, ProbeDigest: probeDigest, Identity: federation, BrowserOIDC: browserOIDC,
		RecoveryTrust: recoveryTrust, VCS: github, MirrorSync: mirrors, StorageID: storageID,
		AttestationKeys: attestationKeys, AdoptionPolicies: adoptionPolicy})
	if err != nil {
		return err
	}
	httpServer := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 15 * time.Minute, WriteTimeout: 20 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	cert, key := os.Getenv("INFRACAIRN_TLS_CERT_FILE"), os.Getenv("INFRACAIRN_TLS_KEY_FILE")
	if (cert == "") != (key == "") {
		return errors.New("configure both INFRACAIRN_TLS_CERT_FILE and INFRACAIRN_TLS_KEY_FILE")
	}
	logger.Info("registry listening", "origin", *public, "storage", storage, "database", driver)
	result := make(chan error, 1)
	go func() {
		if cert != "" {
			result <- httpServer.ServeTLS(listener, cert, key)
		} else {
			result <- httpServer.Serve(listener)
		}
	}()
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	go runDeploymentRetention(runCtx, db)
	var vcsResult chan error
	if github != nil {
		vcsResult = make(chan error, 1)
		go func() { vcsResult <- github.Run(runCtx) }()
	}
	select {
	case err := <-result:
		if !errors.Is(err, http.ErrServerClosed) {
			stopRun()
			if vcsResult != nil {
				_ = <-vcsResult
			}
			return fmt.Errorf("serve: %w", err)
		}
	case err := <-vcsResult:
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if ctx.Err() == nil {
			_ = httpServer.Shutdown(shutdown)
			return fmt.Errorf("GitHub App worker stopped (%T)", err)
		}
		return httpServer.Shutdown(shutdown)
	case <-ctx.Done():
		stopRun()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdown); err != nil {
			return err
		}
	}
	stopRun()
	if vcsResult != nil {
		_ = <-vcsResult
	}
	return nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envBool(name string) bool { return strings.EqualFold(os.Getenv(name), "true") }

func envSecret(name string) (string, error) {
	value, file := os.Getenv(name), os.Getenv(name+"_FILE")
	if value != "" && file != "" {
		return "", fmt.Errorf("configure one of %s or %s_FILE", name, name)
	}
	if file == "" {
		return value, nil
	}
	f, err := os.Open(file)
	if err != nil {
		return "", fmt.Errorf("open %s_FILE: %w", name, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	if err != nil || len(data) > 64<<10 {
		return "", fmt.Errorf("cannot read %s_FILE within its size limit", name)
	}
	return strings.TrimSpace(string(data)), nil
}

func readJSONFile(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return errors.New("invalid or oversized JSON configuration")
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("configuration must contain exactly one JSON value")
	}
	return nil
}

func registryIdentity() (*access.Directory, error) {
	var grants []access.Grant
	if file := os.Getenv("INFRACAIRN_CREDENTIALS_FILE"); file != "" {
		if err := readJSONFile(file, &grants); err != nil {
			return nil, fmt.Errorf("read credentials configuration: %w", err)
		}
	}
	return access.NewDirectory(grants)
}

func signingSeal(dataDir string, local bool) (*access.Seal, error) {
	raw, err := envSecret("INFRACAIRN_TICKET_KEY")
	if err != nil {
		return nil, err
	}
	if raw == "" {
		if !local {
			return nil, errors.New("public deployments require a shared base64url capability key in INFRACAIRN_TICKET_KEY_FILE")
		}
		localKey, err := ensureLocalKey(filepath.Join(dataDir, "local-ticket.key"))
		if err != nil {
			return nil, err
		}
		raw = localKey
	}
	key, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("capability key must use unpadded base64url")
	}
	return access.NewSeal(key)
}
