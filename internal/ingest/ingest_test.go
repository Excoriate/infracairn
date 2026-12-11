package ingest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/Excoriate/infracairn/internal/contracts"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

type testMember struct {
	name string
	body string
	mode fs.FileMode
}

func makeZIP(t *testing.T, entries ...testMember) []byte {
	t.Helper()
	var result bytes.Buffer
	archive := zip.NewWriter(&result)
	for _, entry := range entries {
		head := &zip.FileHeader{Name: entry.name, Method: zip.Store}
		head.SetMode(entry.mode)
		writer, err := archive.CreateHeader(head)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}

func makeTarGzip(t *testing.T, entries ...testMember) []byte {
	t.Helper()
	var result bytes.Buffer
	compressed := gzip.NewWriter(&result)
	archive := tar.NewWriter(compressed)
	if err := archive.WriteHeader(&tar.Header{
		Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": strings.Repeat("a", 40)},
	}); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		header := &tar.Header{
			Name: entry.name, Mode: int64(entry.mode.Perm()), Size: int64(len(entry.body)), Typeflag: tar.TypeReg,
		}
		if entry.mode.IsDir() {
			header.Typeflag = tar.TypeDir
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(archive, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return result.Bytes()
}

func stage(t *testing.T, name string, data []byte, files map[string]Input) catalog.Artifact {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	files[name] = Input{Path: path, Size: int64(len(data))}
	return catalog.Artifact{Filename: name, SHA256: catalog.Digest(data), Size: int64(len(data))}
}

func localStore(t *testing.T) blob.Store {
	t.Helper()
	store, err := blob.OpenStore(t.Context(), blob.Config{Directory: t.TempDir(), Backend: "filesystem"})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func moduleFixture(t *testing.T, filename string, data []byte) (catalog.Manifest, map[string]Input) {
	t.Helper()
	files := make(map[string]Input)
	archive := stage(t, filename, data, files)
	return catalog.Manifest{
		Address:  catalog.Address{Kind: catalog.Module, Namespace: "example", Name: "network", System: "test"},
		Version:  "1.0.0",
		Archive:  &archive,
		Readme:   "submitted text",
		Contract: json.RawMessage(`{"unverified": true}`),
	}, files
}

type refusingStore struct {
	calls int
}

func (s *refusingStore) Put(context.Context, string, io.Reader, int64) error {
	s.calls++
	return errors.New("unverified artifact reached storage")
}

func (*refusingStore) Open(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("unexpected read")
}

func TestPrepareModuleUsesExactArchiveBytesAndSource(t *testing.T) {
	contents := makeZIP(t,
		testMember{"main.tf", "variable \"subnet\" { type = string }", 0o644},
		testMember{"README.txt", "fallback", 0o644},
		testMember{"README.md", "# Published module", 0o644},
		testMember{"examples/minimal/main.tf", "variable \"example_only\" {}", 0o644},
	)
	m, files := moduleFixture(t, "module.zip", contents)
	store := localStore(t)
	result, err := Prepare(t.Context(), m, files, store)
	if err != nil {
		t.Fatal(err)
	}
	if result.Readme != "# Published module" {
		t.Fatal("documentation did not come from the selected root README")
	}
	var metadata contracts.Contract
	if err := json.Unmarshal(result.Contract, &metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.Inputs) != 1 || metadata.Inputs[0].Name != "subnet" {
		t.Fatal("contract did not describe the actual root configuration")
	}
	stored, err := store.Open(t.Context(), result.Archive.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(stored)
	if err := errors.Join(err, stored.Close()); err != nil || !bytes.Equal(content, contents) {
		t.Fatal("stored archive did not match uploaded bytes")
	}
}

func TestPrepareTarGzipUsesDeclaredModuleSubdirectory(t *testing.T) {
	contents := makeTarGzip(t,
		testMember{"./", "", fs.ModeDir | 0o755},
		testMember{"./modules/network/main.tf.json", `{"variable":{"other_region":{"type":"string"}}}`, 0o644},
		testMember{"./modules/network/README.md", "submodule documentation", 0o644},
		testMember{"./modules/db/main.tf", "variable \"db_private\" {}", 0o644},
	)
	m, files := moduleFixture(t, "module.tar.gz", contents)
	if _, err := Prepare(t.Context(), m, files, localStore(t)); !errors.Is(err, contracts.ErrNoConfiguration) {
		t.Fatalf("nested-only archive should not be inferred as root module: %v", err)
	}
	m.ModuleSubdir = "modules/network"
	result, err := Prepare(t.Context(), m, files, localStore(t))
	if err != nil {
		t.Fatal(err)
	}
	var c contracts.Contract
	if err := json.Unmarshal(result.Contract, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Inputs) != 1 || c.Inputs[0].Name != "other_region" || result.Readme != "submodule documentation" {
		t.Fatal("contract or README did not describe the configured subdirectory")
	}
}

func TestPrepareRejectsCorruptOrConflictingArchivesBeforeStorage(t *testing.T) {
	entry := testMember{"main.tf", "variable \"subnet\" {}", 0o644}
	valid := makeZIP(t, entry)
	crcMismatch := bytes.Replace(bytes.Clone(valid), []byte(entry.body), []byte("variable \"change\" {}"), 1)
	if bytes.Equal(crcMismatch, valid) || len(crcMismatch) != len(valid) {
		t.Fatal("CRC control did not change member bytes in place")
	}
	badCount := bytes.Clone(valid)
	trailer := badCount[len(badCount)-22:]
	binary.LittleEndian.PutUint16(trailer[8:], 0)
	binary.LittleEndian.PutUint16(trailer[10:], 0)
	badGzip := makeTarGzip(t, entry)
	badGzip[len(badGzip)-8] ^= 1
	for _, test := range []struct {
		name, file string
		data       []byte
	}{
		{"CRC changed despite correct outer digest", "module.zip", crcMismatch},
		{"ZIP directory count mismatches", "module.zip", badCount},
		{"duplicate path", "module.zip", makeZIP(t, entry, entry)},
		{"case-alias path", "module.zip", makeZIP(t, entry, testMember{"MAIN.TF", entry.body, entry.mode})},
		{"file in place of parent directory", "module.zip", makeZIP(t, entry, testMember{"a/file", "file", 0o644}, testMember{"a", "file", 0o644})},
		{"symbolic link member", "module.zip", makeZIP(t, entry, testMember{"safe-link", "main.tf", fs.ModeSymlink | 0o777})},
		{"gzip footer corruption", "module.tar.gz", badGzip},
		{"concatenated gzip", "module.tar.gz", append(makeTarGzip(t, entry), makeTarGzip(t, entry)...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, files := moduleFixture(t, test.file, test.data)
			store := &refusingStore{}
			if _, err := Prepare(t.Context(), m, files, store); !errors.Is(err, ErrInvalid) || store.calls != 0 {
				t.Fatalf("expected invalid archive and no writes, got error %v and %d writes", err, store.calls)
			}
		})
	}
}

func TestPrepareRequiresExactUploadSetAndDigest(t *testing.T) {
	contents := makeZIP(t, testMember{"main.tf", "variable \"required\" {}", 0o644})
	m, files := moduleFixture(t, "module.zip", contents)
	stage(t, "extra", []byte("unexpected"), files)
	store := &refusingStore{}
	if _, err := Prepare(t.Context(), m, files, store); !errors.Is(err, ErrInvalid) || store.calls != 0 {
		t.Fatalf("unexpected files must be rejected before writing: %v", err)
	}
	delete(files, "extra")
	m.Archive.SHA256 = strings.Repeat("0", 64)
	if _, err := Prepare(t.Context(), m, files, store); !errors.Is(err, ErrInvalid) || store.calls != 0 {
		t.Fatalf("incorrect SHA-256 must be rejected before writing: %v", err)
	}
}

func TestPrepareBindsProviderPlatformsToTrustedSignedSums(t *testing.T) {
	config := &packet.Config{RSABits: 2048, DefaultHash: crypto.SHA256}
	key, err := openpgp.NewEntity("Fixture signing key", "", "", config)
	if err != nil {
		t.Fatal(err)
	}
	var publicKey bytes.Buffer
	encoded, err := armor.Encode(&publicKey, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(key.Serialize(encoded), encoded.Close()); err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(key.PrimaryKey.Fingerprint))
	m := catalog.Manifest{
		Address:   catalog.Address{Kind: catalog.Provider, Namespace: "example", Name: "test"},
		Version:   "1.2.3",
		Protocols: []string{"6.0"},
		Key:       &catalog.SigningKey{Armor: publicKey.String(), ID: "supplied", Fingerprint: "supplied"},
	}
	files := make(map[string]Input)
	for _, target := range []struct{ os, arch, executable string }{
		{"windows", "amd64", "terraform-provider-test_v1.2.3.exe"},
		{"linux", "arm64", "terraform-provider-test_v1.2.3_x5"},
	} {
		data := makeZIP(t, testMember{target.executable, "inert fixture file", 0o755})
		name := fmt.Sprintf("terraform-provider-test_1.2.3_%s_%s.zip", target.os, target.arch)
		m.Platforms = append(m.Platforms, catalog.Platform{OS: target.os, Arch: target.arch, Archive: stage(t, name, data, files)})
	}
	var sums strings.Builder
	for _, p := range m.Platforms {
		fmt.Fprintf(&sums, "%s  %s\n", p.Archive.SHA256, p.Archive.Filename)
	}
	// A complete upstream signature can cover assets beyond our chosen platforms.
	fmt.Fprintf(&sums, "%s *terraform-provider-test_1.2.3_manifest.json\n", strings.Repeat("3", 64))
	sign := func(body string) []byte {
		t.Helper()
		var result bytes.Buffer
		if err := openpgp.DetachSign(&result, key, strings.NewReader(body), config); err != nil {
			t.Fatal(err)
		}
		return result.Bytes()
	}
	correctSig := sign(sums.String())
	setChecksums := func(body string, sig []byte) {
		for name := range files {
			if strings.Contains(name, "SHA256SUMS") {
				delete(files, name)
			}
		}
		c := stage(t, "test_SHA256SUMS", []byte(body), files)
		s := stage(t, "test_SHA256SUMS.sig", sig, files)
		m.Checksums, m.Signature = &c, &s
	}
	setChecksums(sums.String(), correctSig)
	store := localStore(t)
	verified, err := PrepareTrusted(t.Context(), m, files, store, []string{strings.ToLower(fingerprint)})
	if err != nil {
		t.Fatal(err)
	}
	if verified.Key.Fingerprint != fingerprint || verified.Key.ID != fmt.Sprintf("%016X", key.PrimaryKey.KeyId) ||
		len(verified.Platforms) != 2 || verified.Platforms[0].OS != "linux" {
		t.Fatal("verified signer identity or platform order was incorrect")
	}
	for _, artifact := range verified.Artifacts() {
		f, err := store.Open(t.Context(), artifact.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := io.ReadAll(f)
		if err := errors.Join(err, f.Close()); err != nil || catalog.Digest(stored) != artifact.SHA256 {
			t.Fatal("a declared provider asset was not independently retrievable by its digest")
		}
	}
	refusing := &refusingStore{}
	if _, err := PrepareTrusted(t.Context(), m, files, refusing, []string{strings.Repeat("A", 40)}); !errors.Is(err, ErrTrust) || refusing.calls != 0 {
		t.Fatalf("untrusted signer accepted: %v", err)
	}
	wrong := strings.Replace(sums.String(), m.Platforms[0].Archive.SHA256, strings.Repeat("0", 64), 1)
	setChecksums(wrong, correctSig)
	if _, err := PrepareTrusted(t.Context(), m, files, refusing, []string{fingerprint}); !errors.Is(err, ErrInvalid) || refusing.calls != 0 {
		t.Fatalf("signature over different checksum file accepted: %v", err)
	}
	setChecksums(wrong, sign(wrong))
	if _, err := PrepareTrusted(t.Context(), m, files, refusing, []string{fingerprint}); !errors.Is(err, ErrInvalid) || refusing.calls != 0 {
		t.Fatalf("authentic signature with wrong platform checksum accepted: %v", err)
	}
}
