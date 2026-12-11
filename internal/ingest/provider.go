package ingest

import (
	"bytes"
	"context"
	"crypto"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/Excoriate/infracairn/internal/catalog"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const (
	maxChecksumBytes  = 1 << 20
	maxSignatureBytes = 64 << 10
	publicArmorHeader = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	publicArmorFooter = "-----END PGP PUBLIC KEY BLOCK-----"
)

func verifyProvider(ctx context.Context, manifest catalog.Manifest, files map[string]Input, trust *[]string) (*catalog.SigningKey, error) {
	sums, err := readSmall(ctx, files[manifest.Checksums.Filename], maxChecksumBytes)
	if err != nil {
		return nil, err
	}
	signature, err := readSmall(ctx, files[manifest.Signature.Filename], maxSignatureBytes)
	if err != nil {
		return nil, err
	}
	key, err := verifiedKey(manifest.Key.Armor, sums, signature)
	if err != nil {
		return nil, err
	}
	if trust != nil && !trustedFingerprint(key.Fingerprint, *trust) {
		return nil, ErrTrust
	}
	checksums, err := parseChecksums(sums)
	if err != nil {
		return nil, err
	}
	for _, platform := range manifest.Platforms {
		filename := platform.Archive.Filename
		name := "terraform-provider-" + manifest.Name
		wantFilename := fmt.Sprintf("%s_%s_%s_%s.zip", name, manifest.Version, platform.OS, platform.Arch)
		if filename != wantFilename || checksums[filename] != platform.Archive.SHA256 {
			return nil, fmt.Errorf("%w: authenticated checksum or filename does not match %s/%s", ErrInvalid, platform.OS, platform.Arch)
		}
		if err := inspectProviderZIP(ctx, files[filename], name, manifest.Version, platform.OS); err != nil {
			return nil, fmt.Errorf("provider archive %q: %w", filename, err)
		}
	}
	return key, nil
}

func readSmall(ctx context.Context, input Input, limit int64) ([]byte, error) {
	if input.Size > limit {
		return nil, invalid("provider checksum or signature exceeds the size limit")
	}
	f, err := openInput(input)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, f}, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != input.Size {
		return nil, invalid("provider checksum or signature size changed")
	}
	return data, nil
}

func verifiedKey(publicKey string, checksums, signature []byte) (*catalog.SigningKey, error) {
	text := strings.TrimSpace(publicKey)
	body, trailing, found := strings.Cut(text, publicArmorFooter)
	if !strings.HasPrefix(text, publicArmorHeader+"\n") && !strings.HasPrefix(text, publicArmorHeader+"\r\n") ||
		!found || strings.TrimSpace(trailing) != "" || strings.Count(body, publicArmorHeader) != 1 {
		return nil, invalid("expected one ASCII-armored OpenPGP public key")
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(text))
	if err != nil || len(ring) != 1 || ring[0].PrimaryKey == nil || ring[0].PrivateKey != nil {
		return nil, invalid("OpenPGP public key is malformed or contains private material")
	}
	for _, subkey := range ring[0].Subkeys {
		if subkey.PrivateKey != nil {
			return nil, invalid("OpenPGP public key block contains private material")
		}
	}
	signatureReader := bytes.NewReader(signature)
	input, err := packet.Read(signatureReader)
	sig, ok := input.(*packet.Signature)
	if err != nil || !ok || sig == nil || sig.SigType != packet.SigTypeBinary || signatureReader.Len() != 0 {
		return nil, invalid("expected one binary detached OpenPGP signature")
	}
	signer, err := openpgp.CheckDetachedSignatureAndHash(ring, bytes.NewReader(checksums), bytes.NewReader(signature),
		[]crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}, nil)
	if err != nil || signer == nil || signer.PrimaryKey == nil {
		return nil, invalid("provider checksums failed signature verification")
	}
	return &catalog.SigningKey{
		ID:          fmt.Sprintf("%016X", signer.PrimaryKey.KeyId),
		Fingerprint: strings.ToUpper(hex.EncodeToString(signer.PrimaryKey.Fingerprint)),
		Armor:       text + "\n",
	}, nil
}

func trustedFingerprint(fingerprint string, allow []string) bool {
	for _, assigned := range allow {
		if strings.EqualFold(assigned, fingerprint) {
			return true
		}
	}
	return false
}

func parseChecksums(data []byte) (map[string]string, error) {
	checksums := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		// sha256sum uses one space followed by a mode marker of space or
		// asterisk. Keep the authenticated file unchanged for consumers.
		if len(line) < 67 || line[64] != ' ' || line[65] != ' ' && line[65] != '*' {
			return nil, invalid("signed checksum list is malformed")
		}
		name := line[66:]
		sum := strings.ToLower(line[:64])
		if err := (catalog.Artifact{Filename: name, SHA256: sum, Size: 1}).Validate(); err != nil {
			return nil, invalid("signed checksum list contains an invalid entry")
		}
		if _, exists := checksums[name]; exists {
			return nil, invalid("signed checksum list contains a duplicate filename")
		}
		checksums[name] = sum
	}
	if len(checksums) == 0 {
		return nil, invalid("signed checksum list is empty")
	}
	return checksums, nil
}

func inspectProviderZIP(ctx context.Context, input Input, name, version, os string) error {
	executables := 0
	binaryName := name + "_v" + version
	err := inspectZIP(ctx, input, maxProviderExpandedBytes, func(entry archiveMember, _ io.Reader) error {
		candidate := entry.name
		if os == "windows" {
			if !strings.HasSuffix(candidate, ".exe") {
				return nil
			}
			candidate = strings.TrimSuffix(candidate, ".exe")
		}
		if candidate != binaryName {
			suffix, ok := strings.CutPrefix(candidate, binaryName+"_x")
			if !ok || suffix == "" || strings.ContainsFunc(suffix, func(r rune) bool { return r < '0' || r > '9' }) {
				return nil
			}
		}
		if entry.size == 0 || (os != "windows" && entry.mode.Perm()&0o111 == 0) {
			return invalid("provider executable is empty or lacks execute permission")
		}
		executables++
		return nil
	})
	if err != nil {
		return err
	}
	if executables != 1 {
		return invalid("provider ZIP requires exactly one versioned executable at its root")
	}
	return nil
}
