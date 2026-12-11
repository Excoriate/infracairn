// Generate two inert provider releases with a disposable signing key for the browser suite.
package main

import (
	"archive/zip"
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "An output directory is required.")
		os.Exit(1)
	}
	if err := writeFixtures(os.Args[1]); err != nil {
		fmt.Fprintf(os.Stderr, "Could not make signed browser fixtures: %v\n", err)
		os.Exit(1)
	}
}

func writeFixtures(root string) error {
	config := &packet.Config{RSABits: 2048, DefaultHash: crypto.SHA256}
	key, err := openpgp.NewEntity("InfraCairn browser fixture", "", "", config)
	if err != nil {
		return err
	}
	var publicKey bytes.Buffer
	armored, err := armor.Encode(&publicKey, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := errors.Join(key.Serialize(armored), armored.Close()); err != nil {
		return err
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(key.PrimaryKey.Fingerprint))
	trust, err := json.Marshal(map[string][]string{"browser": {fingerprint}})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "trusted-keys.json"), trust, 0o600); err != nil {
		return err
	}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		if err := writeRelease(root, version, publicKey.String(), key, config); err != nil {
			return err
		}
	}
	return nil
}

func writeRelease(root, version, publicKey string, key *openpgp.Entity, config *packet.Config) error {
	directory := filepath.Join(root, version)
	if err := os.Mkdir(directory, 0o700); err != nil {
		return err
	}
	write := func(name string, body []byte) error { return os.WriteFile(filepath.Join(directory, name), body, 0o600) }
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	header := &zip.FileHeader{Name: "terraform-provider-edge_v" + version, Method: zip.Deflate}
	header.SetMode(0o755)
	member, err := zw.CreateHeader(header)
	if err != nil {
		return err
	}
	if _, err := member.Write([]byte("#!/bin/sh\nexit 79\n")); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	stem := "terraform-provider-edge_" + version
	archiveFile := artifact(stem+"_linux_amd64.zip", archive.Bytes())
	sums := fmt.Sprintf("%s  %s\n", archiveFile.SHA256, archiveFile.Filename)
	sumsFile := artifact(stem+"_SHA256SUMS", []byte(sums))
	var signature bytes.Buffer
	if err := openpgp.DetachSign(&signature, key, strings.NewReader(sums), config); err != nil {
		return err
	}
	signatureFile := artifact(sumsFile.Filename+".sig", signature.Bytes())
	manifest := catalog.Manifest{
		Address: catalog.Address{Kind: catalog.Provider, Namespace: "browser", Name: "edge"}, Version: version,
		Title: "Edge provider fixture", Protocols: []string{"5.0"}, Key: &catalog.SigningKey{Armor: publicKey},
		Platforms: []catalog.Platform{{OS: "linux", Arch: "amd64", Archive: *archiveFile}},
		Checksums: sumsFile, Signature: signatureFile,
	}
	body, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	return errors.Join(write(archiveFile.Filename, archive.Bytes()), write(sumsFile.Filename, []byte(sums)),
		write(signatureFile.Filename, signature.Bytes()), write("manifest.json", body))
}

func artifact(filename string, body []byte) *catalog.Artifact {
	return &catalog.Artifact{Filename: filename, SHA256: catalog.Digest(body), Size: int64(len(body))}
}
