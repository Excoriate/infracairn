package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Excoriate/infracairn/internal/adoption"
	"github.com/Excoriate/infracairn/internal/attestation"
	"github.com/Excoriate/infracairn/internal/catalog"
)

var attestationKeyID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func observationConfig(origin string) (attestation.Trust, []adoption.Policy, error) {
	var attestationKeys attestation.Trust
	if path := os.Getenv("INFRACAIRN_ATTESTATION_KEYS_FILE"); path != "" {
		if err := readJSONFile(path, &attestationKeys); err != nil || len(attestationKeys) > 256 {
			return nil, nil, errors.New("invalid authorized artifact attestation keys")
		}
		for namespace, keys := range attestationKeys {
			if !catalog.ValidNamespace(namespace) || len(keys) == 0 || len(keys) > 64 {
				return nil, nil, errors.New("invalid namespace in the artifact attestation key configuration")
			}
			for id, key := range keys {
				if !attestationKeyID.MatchString(id) || len(key) != ed25519.PublicKeySize {
					return nil, nil, errors.New("invalid artifact attestation key")
				}
			}
		}
	}

	var policies []adoption.Policy
	if path := os.Getenv("INFRACAIRN_ADOPTION_POLICIES_FILE"); path != "" {
		if err := readJSONFile(path, &policies); err != nil || len(policies) > 1024 {
			return nil, nil, errors.New("invalid deployment observation policies")
		}
		seen := map[[5]string]bool{}
		for _, policy := range policies {
			signingScope := [5]string{policy.Namespace, policy.PrincipalID, policy.Workflow, policy.Profile, policy.Target}
			if policy.Validate() != nil || policy.Origin != strings.TrimRight(origin, "/") || seen[signingScope] {
				return nil, nil, errors.New("deployment observation policies must have valid unique scopes for this registry")
			}
			seen[signingScope] = true
		}
	}
	return attestationKeys, policies, nil
}

func runDeploymentRetention(ctx context.Context, db *catalog.DB) {
	tick := time.NewTicker(15 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			sweep, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, _ = db.PruneDeploymentObservations(sweep)
			cancel()
		}
	}
}
