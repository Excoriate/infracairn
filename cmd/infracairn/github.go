package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/vcs"
)

func configureGitHub(ctx context.Context, driver, location, staging string, db *catalog.DB, store blob.Store, recovery bool) (*vcs.Service, func(), error) {
	closeQueue := func() {}
	appID := os.Getenv("INFRACAIRN_GITHUB_APP_ID")
	bindingsPath := os.Getenv("INFRACAIRN_GITHUB_BINDINGS_FILE")
	key, err := envSecret("INFRACAIRN_GITHUB_PRIVATE_KEY")
	if err != nil {
		return nil, closeQueue, err
	}
	hook, err := envSecret("INFRACAIRN_GITHUB_WEBHOOK_SECRET")
	if err != nil {
		return nil, closeQueue, err
	}
	if appID == "" && bindingsPath == "" && key == "" && hook == "" {
		return nil, closeQueue, nil
	}
	if recovery {
		return nil, closeQueue, errors.New("disable GitHub App ingestion to serve a sealed recovery catalog")
	}
	if appID == "" || bindingsPath == "" || key == "" || hook == "" {
		return nil, closeQueue, errors.New("GitHub App configuration requires app ID, bindings, private key and webhook secret")
	}
	bindings, err := vcs.LoadBindings(bindingsPath)
	if err != nil {
		return nil, closeQueue, fmt.Errorf("invalid GitHub App bindings (%T)", err)
	}
	source, err := vcs.NewGitHub(appID, []byte(key))
	if err != nil {
		return nil, closeQueue, errors.New("invalid GitHub App ID or private key")
	}
	queue, err := vcs.OpenQueue(ctx, driver, location)
	if err != nil {
		return nil, closeQueue, fmt.Errorf("cannot initialize GitHub App queue (%T)", err)
	}
	service, err := vcs.New(vcs.Config{Queue: queue, Bindings: bindings, WebhookSecret: []byte(hook),
		Source: source, Catalog: db, Blobs: store, UploadDir: staging})
	if err != nil {
		_ = queue.Close()
		return nil, closeQueue, fmt.Errorf("invalid GitHub App queue configuration (%T)", err)
	}
	return service, func() { _ = queue.Close() }, nil
}
