//go:build integration

package contracts

import (
	"archive/zip"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEngineProviderConstraintAgreement(t *testing.T) {
	const origin = "registry.infracairn.test/acme/probe"
	scratch := t.TempDir()
	platform := runtime.GOOS + "_" + runtime.GOARCH
	mirror := filepath.Join(scratch, "mirror")
	mirrorPackage := filepath.Join(mirror, filepath.FromSlash(origin))
	if err := os.MkdirAll(mirrorPackage, 0o700); err != nil {
		t.Fatal(err)
	}
	var candidates []ProviderVersion
	for _, version := range []string{"1.2.10", "1.3.0", "1.5.0-beta.1"} {
		writeInstallOnlyProvider(t, mirrorPackage, version, platform)
		candidates = append(candidates, ProviderVersion{Version: version, Platforms: []string{platform}})
	}
	cliConfig := filepath.Join(scratch, "client.rc")
	writeFixture(t, cliConfig, fmt.Sprintf(`provider_installation {
  filesystem_mirror {
    path = %q
    include = [%q]
  }
}
`, filepath.ToSlash(mirror), origin))
	for _, engine := range []string{"terraform", "tofu"} {
		enginePath, err := exec.LookPath(engine)
		if err != nil {
			t.Fatalf("integration suite requires %s: %v", engine, err)
		}
		for _, test := range []struct {
			name    string
			root    string
			child   string
			version string
		}{
			{"stable", ">= 1.2.0", "~> 1.2.0", "1.2.10"},
			{"conflict", "< 1.3.0", "~> 1.3.0", ""},
			{"explicit-prerelease", ">= 1.0.0", "= 1.5.0-beta.1", "1.5.0-beta.1"},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				work := t.TempDir()
				if err := os.Mkdir(filepath.Join(work, "nested"), 0o700); err != nil {
					t.Fatal(err)
				}
				config := func(constraint string) string {
					return fmt.Sprintf(`terraform {
  required_providers {
     probe = { source = %q, version = %q }
  }
}
`, origin, constraint)
				}
				root := config(test.root) + "module \"nested\" { source = \"./nested\" }\n"
				child := config(test.child)
				writeFixture(t, filepath.Join(work, "main.tf"), root)
				writeFixture(t, filepath.Join(work, "nested", "main.tf"), child)
				known := []ProviderRequirement{
					analyze(t, "main.tf", root).Providers[0].Requirement("root"),
					analyze(t, "main.tf", child).Providers[0].Requirement("module.nested"),
				}
				result := analyzeConstraints(t, ConstraintQuery{
					ProviderAddress: origin, Platform: platform, Requirements: known, Versions: candidates,
					CompleteRequirements: true, CompleteCatalog: true,
				})

				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				init := exec.CommandContext(ctx, enginePath, "init", "-backend=false", "-input=false", "-no-color")
				init.Dir = work
				init.Env = append(os.Environ(),
					"CHECKPOINT_DISABLE=1", "TF_IN_AUTOMATION=1", "TF_CLI_CONFIG_FILE="+cliConfig,
					"TF_CLI_ARGS=", "TF_CLI_ARGS_init=", "TF_DATA_DIR="+filepath.Join(work, ".terraform"),
					"TF_PLUGIN_CACHE_DIR=", "TF_LOG=", "TF_LOG_PATH=",
				)
				diagnostic, err := init.CombinedOutput()
				if test.version == "" {
					text := strings.Join(strings.Fields(string(diagnostic)), " ")
					if result.Status != ConstraintConflict || err == nil ||
						!strings.Contains(text, "no available releases match the given constraints") {
						t.Fatalf("expected a solver and CLI conflict: %#v; %v\n%s", result, err, diagnostic)
					}
					return
				}
				if err != nil || result.Status != ConstraintMatch || len(result.PlatformVersions) == 0 ||
					result.PlatformVersions[0] != test.version {
					t.Fatalf("expected available version %s: %#v; %v\n%s", test.version, result, err, diagnostic)
				}
				lock, err := os.ReadFile(filepath.Join(work, ".terraform.lock.hcl"))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(strings.Join(strings.Fields(string(lock)), " "), fmt.Sprintf("version = %q", test.version)) {
					t.Fatal("CLI lockfile chose a different version")
				}
			})
		}
	}
}

// init only installs the archive. A text file is enough to observe version
// selection, and cannot be executed as a provider by this test.
func writeInstallOnlyProvider(t *testing.T, directory, version, platform string) {
	t.Helper()
	filename := filepath.Join(directory, fmt.Sprintf("terraform-provider-probe_%s_%s.zip", version, platform))
	file, err := os.Create(filename)
	if err != nil {
		t.Fatal(err)
	}
	pkg := zip.NewWriter(file)
	header := &zip.FileHeader{Name: "terraform-provider-probe_v" + version}
	header.SetMode(0o755)
	payload, err := pkg.CreateHeader(header)
	if err == nil {
		_, err = payload.Write([]byte("provider selection fixture"))
	}
	closePackage := pkg.Close()
	closeFile := file.Close()
	for _, err := range []error{err, closePackage, closeFile} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func writeFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
