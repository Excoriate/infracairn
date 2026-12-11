// Package attestation authenticates optional, artifact-bound provenance and
// software bills of materials submitted to the registry.
package attestation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"
)

type Format string

const (
	SLSA      Format = "slsa-provenance"
	SPDX      Format = "spdx"
	CycloneDX Format = "cyclonedx"

	MaxDocumentBytes   = 4 << 20
	MaxSubmissionBytes = ((MaxDocumentBytes+2)/3)*4 + (16 << 10)

	signatureDomain = "infracairn-artifact-attestation-v1\x00"
)

var (
	ErrFormat    = errors.New("unsupported or malformed artifact attestation document")
	ErrBinding   = errors.New("attestation does not identify the admitted artifact")
	ErrTrust     = errors.New("attestation signer is not authorized for the exact namespace")
	ErrSignature = errors.New("attestation signature does not match the bound document")

	namespacePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9_-]{0,62}[a-zA-Z0-9])?$`)
	digestPattern    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	platformPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	keyPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// Binding identifies one exact registry artifact. Both platform fields are
// empty for modules. The caller derives the expected binding from the catalog.
type Binding struct {
	Namespace     string `json:"namespace"`
	ReleaseID     string `json:"release_id"`
	ArchiveSHA256 string `json:"archive_sha256"`
	OS            string `json:"os,omitempty"`
	Arch          string `json:"arch,omitempty"`
}

type Submission struct {
	Binding
	Format    Format `json:"format"`
	Document  []byte `json:"document"`
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

// Trust is an out-of-band exact namespace/key ID lookup, configured by the
// operator. Key material carried by a submission has no authority.
type Trust map[string]map[string]ed25519.PublicKey

type Summary struct {
	Binding
	Format               Format `json:"format"`
	DocumentSHA256       string `json:"document_sha256"`
	KeyID                string `json:"key_id"`
	SpecificationVersion string `json:"specification_version"`
}

// Sign returns an attestation with its original document bytes and the
// detached signature for that document digest and binding.
func Sign(s Submission, privateKey ed25519.PrivateKey) (Submission, error) {
	if err := s.validate(); err != nil {
		return Submission{}, err
	}
	if len(privateKey) != ed25519.PrivateKeySize || !bytes.Equal(privateKey, ed25519.NewKeyFromSeed(privateKey.Seed())) {
		return Submission{}, ErrTrust
	}
	s.Document = bytes.Clone(s.Document)
	if _, err := validateDocument(s.Format, s.Document, s.ArchiveSHA256); err != nil {
		return Submission{}, err
	}
	message, err := s.signable(digest(s.Document))
	if err != nil {
		return Submission{}, err
	}
	s.Signature = ed25519.Sign(privateKey, message)
	return s, nil
}

// Verify authenticates the exact document and artifact against independent
// catalog and signer authorities, then validates the document's data profile.
// It verifies what the namespace signer submitted, without verifying the
// claimed build, scanner coverage, or the contents of referenced resources.
func Verify(s Submission, expected Binding, trust Trust) (Summary, error) {
	if s.Binding != expected {
		return Summary{}, ErrBinding
	}
	if err := s.validate(); err != nil {
		return Summary{}, err
	}
	publicKey := trust[expected.Namespace][s.KeyID]
	var zero [ed25519.PublicKeySize]byte
	if len(publicKey) != ed25519.PublicKeySize || bytes.Equal(publicKey, zero[:]) {
		return Summary{}, ErrTrust
	}
	documentDigest := digest(s.Document)
	message, err := s.signable(documentDigest)
	if err != nil {
		return Summary{}, err
	}
	if !ed25519.Verify(publicKey, message, s.Signature) {
		return Summary{}, ErrSignature
	}
	version, err := validateDocument(s.Format, s.Document, s.ArchiveSHA256)
	if err != nil {
		return Summary{}, err
	}
	return Summary{Binding: s.Binding, Format: s.Format, DocumentSHA256: documentDigest, KeyID: s.KeyID, SpecificationVersion: version}, nil
}

func (s Submission) validate() error {
	b := s.Binding
	if !namespacePattern.MatchString(b.Namespace) || !digestPattern.MatchString(b.ReleaseID) || !digestPattern.MatchString(b.ArchiveSHA256) ||
		(b.OS != "" || b.Arch != "") && (!platformPattern.MatchString(b.OS) || !platformPattern.MatchString(b.Arch)) {
		return ErrBinding
	}
	if !keyPattern.MatchString(s.KeyID) {
		return ErrTrust
	}
	if (s.Format != SLSA && s.Format != SPDX && s.Format != CycloneDX) || len(s.Document) == 0 || len(s.Document) > MaxDocumentBytes {
		return ErrFormat
	}
	return nil
}

func (s Submission) signable(documentSHA256 string) ([]byte, error) {
	message := struct {
		Binding
		Format         Format `json:"format"`
		DocumentSHA256 string `json:"document_sha256"`
		KeyID          string `json:"key_id"`
	}{s.Binding, s.Format, documentSHA256, s.KeyID}
	raw, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	return append([]byte(signatureDomain), raw...), nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// UnmarshalJSON keeps the submission envelope exact and preserves the raw
// document bytes. Unknown and duplicate fields are refused before admission.
func (s *Submission) UnmarshalJSON(raw []byte) error {
	if len(raw) > MaxSubmissionBytes || !utf8.Valid(raw) {
		return ErrFormat
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if first, err := decoder.Token(); err != nil || first != json.Delim('{') {
		return ErrFormat
	}
	var result Submission
	required := map[string]any{
		"namespace": &result.Namespace, "release_id": &result.ReleaseID, "archive_sha256": &result.ArchiveSHA256,
		"format": &result.Format, "document": &result.Document, "key_id": &result.KeyID, "signature": &result.Signature,
	}
	optional := map[string]any{"os": &result.OS, "arch": &result.Arch}
	for decoder.More() {
		token, err := decoder.Token()
		name, key := token.(string)
		if err != nil || !key {
			return ErrFormat
		}
		field := required[name]
		if field == nil {
			field = optional[name]
		}
		// All wire values are strings, including the two base64 fields.
		// Using Token avoids accepting JSON null as an empty platform field.
		value, err := decoder.Token()
		str, valid := value.(string)
		if err != nil || !valid || field == nil || setWireField(field, str) != nil {
			return ErrFormat
		}
		delete(required, name)
		delete(optional, name)
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || len(required) != 0 {
		return ErrFormat
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrFormat
	}
	*s = result
	return nil
}

func setWireField(field any, value string) error {
	switch target := field.(type) {
	case *string:
		*target = value
	case *Format:
		*target = Format(value)
	case *[]byte:
		decoded, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(value) != base64.StdEncoding.EncodedLen(len(decoded)) {
			return ErrFormat
		}
		*target = decoded
	default:
		return ErrFormat
	}
	return nil
}
