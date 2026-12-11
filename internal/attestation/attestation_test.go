package attestation_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Excoriate/infracairn/internal/attestation"
)

const cyclonedx = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"module-support"}]}`

const spdx = `{
  "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0",
  "documentNamespace": "https://sbom.example.com/fixture", "name": "fixture archive",
  "creationInfo": {"created": "2026-12-11T00:00:00Z", "creators": ["Tool: fixture-scanner"]},
  "packages": [{"SPDXID":"SPDXRef-fixture","name":"fixture","downloadLocation":"NOASSERTION"}]
}`

func TestValidProvenanceAndSBOMsPreserveOriginalBytes(t *testing.T) {
	module := binding()
	provider := module
	provider.OS, provider.Arch = "linux", "arm64"
	public, private := keypair(t)
	var requests atomic.Int64
	links := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer links.Close()
	withLinks := fmt.Sprintf(`{"$schema":%q,"bomFormat":"CycloneDX","specVersion":"1.7","externalReferences":[{"type":"website","url":%q}]}`,
		links.URL+"/schema", links.URL+"/reference")
	for _, tt := range []struct {
		name, document, version string
		format                  attestation.Format
		binding                 attestation.Binding
	}{
		{"provenance for multiple provider platforms", provenance(provider.ArchiveSHA256, links.URL), "1", attestation.SLSA, provider},
		{"SPDX 2.3 module", spdx, "2.3", attestation.SPDX, module},
		{"CycloneDX 1.6 module", cyclonedx, "1.6", attestation.CycloneDX, module},
		{"CycloneDX 1.7 references remain inert", withLinks, "1.7", attestation.CycloneDX, module},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := signed(t, tt.binding, tt.format, "ci-1", tt.document, private)
			wire, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			var received attestation.Submission
			if err := json.Unmarshal(wire, &received); err != nil {
				t.Fatal(err)
			}
			summary, err := attestation.Verify(received, tt.binding, trustFor(tt.binding.Namespace, "ci-1", public))
			if err != nil || summary.Binding != tt.binding || summary.Format != tt.format || summary.KeyID != "ci-1" ||
				summary.SpecificationVersion != tt.version || summary.DocumentSHA256 != shaDigest([]byte(tt.document)) || !bytes.Equal(received.Document, []byte(tt.document)) {
				t.Fatalf("exact document summary did not round-trip: %+v, %v", summary, err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("attestation validation followed %d document URLs", got)
	}
}

func TestSignatureAndScopeRejectSubstitution(t *testing.T) {
	expected := binding()
	expected.OS, expected.Arch = "linux", "amd64"
	public, private := keypair(t)
	wrongPublic, _ := keypair(t)
	trust := trustFor(expected.Namespace, "ci-1", public)
	s := signed(t, expected, attestation.CycloneDX, "ci-1", cyclonedx, private)
	otherRelease := expected
	otherRelease.ReleaseID = shaDigest([]byte("another admitted release using identical bytes"))
	otherPlatform := expected
	otherPlatform.Arch = "arm64"
	otherHash := expected
	otherHash.ArchiveSHA256 = shaDigest([]byte("a different admitted archive"))
	otherNamespace := expected
	otherNamespace.Namespace = "foreign"
	for _, tt := range []struct {
		name     string
		expected attestation.Binding
	}{
		{"same archive other release", otherRelease},
		{"same archive other provider platform", otherPlatform},
		{"different archive", otherHash},
		{"different namespace", otherNamespace},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := attestation.Verify(s, tt.expected, trust); !errors.Is(err, attestation.ErrBinding) {
				t.Fatalf("verification accepted another target: %v", err)
			}
			altered := s
			altered.Binding = tt.expected
			if _, err := attestation.Verify(altered, tt.expected, trustFor(tt.expected.Namespace, "ci-1", public)); !errors.Is(err, attestation.ErrSignature) {
				t.Fatalf("readdressing preserved the original signature: %v", err)
			}
		})
	}
	tampered := s
	tampered.Document = append(bytes.Clone(s.Document), '\n')
	if _, err := attestation.Verify(tampered, expected, trust); !errors.Is(err, attestation.ErrSignature) {
		t.Fatalf("same meaning but different document bytes passed: %v", err)
	}
	tampered = s
	tampered.Signature = bytes.Clone(s.Signature)
	tampered.Signature[0] ^= 0x80
	if _, err := attestation.Verify(tampered, expected, trust); !errors.Is(err, attestation.ErrSignature) {
		t.Fatalf("altered detached signature passed: %v", err)
	}
	if _, err := attestation.Verify(s, expected, trustFor("foreign", "ci-1", public)); !errors.Is(err, attestation.ErrTrust) {
		t.Fatalf("another namespace's valid key authorized this submission: %v", err)
	}
	if _, err := attestation.Verify(s, expected, trustFor(expected.Namespace, "ci-1", wrongPublic)); !errors.Is(err, attestation.ErrSignature) {
		t.Fatalf("wrong trust key accepted the signature: %v", err)
	}
	otherKeyID := s
	otherKeyID.KeyID = "other"
	if _, err := attestation.Verify(otherKeyID, expected, trustFor(expected.Namespace, "other", public)); !errors.Is(err, attestation.ErrSignature) {
		t.Fatalf("key ID substitution passed: %v", err)
	}
	otherFormat := s
	otherFormat.Format = attestation.SPDX
	if _, err := attestation.Verify(otherFormat, expected, trust); !errors.Is(err, attestation.ErrSignature) {
		t.Fatalf("format substitution passed: %v", err)
	}
}

func TestDocumentShapeAndBoundsRejectSignedInvalidInputs(t *testing.T) {
	public, private := keypair(t)
	binding := binding()
	trust := trustFor(binding.Namespace, "ci-1", public)
	for _, tt := range []struct {
		name     string
		format   attestation.Format
		document string
		want     error
	}{
		{"unknown format", "binary", cyclonedx, attestation.ErrFormat},
		{"unknown CycloneDX version", attestation.CycloneDX, strings.Replace(cyclonedx, `"1.6"`, `"6.1"`, 1), attestation.ErrFormat},
		{"strict SPDX required fields", attestation.SPDX, `{"spdxVersion":"SPDX-2.3"}`, attestation.ErrFormat},
		{"SBOM format confusion", attestation.SPDX, cyclonedx, attestation.ErrFormat},
		{"duplicate nested fields", attestation.CycloneDX, `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"x":1,"x":2}}`, attestation.ErrFormat},
		{"unknown top-level field", attestation.CycloneDX, `{"bomFormat":"CycloneDX","specVersion":"1.6","key":"embedded"}`, attestation.ErrFormat},
		{"array contains nonobject", attestation.CycloneDX, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":["test"]}`, attestation.ErrFormat},
		{"valid JSON followed by more JSON", attestation.CycloneDX, cyclonedx + "{}", attestation.ErrFormat},
		{"depth exceeds bound", attestation.CycloneDX, `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"x":` + strings.Repeat("[", attestation.MaxDocumentDepth+2) + "0" + strings.Repeat("]", attestation.MaxDocumentDepth+2) + "}}", attestation.ErrFormat},
		{"size exceeds bound", attestation.CycloneDX, cyclonedx + strings.Repeat(" ", attestation.MaxDocumentBytes), attestation.ErrFormat},
		{"provenance lists other artifacts", attestation.SLSA, provenance(shaDigest([]byte("different")), "https://build.example.com"), attestation.ErrBinding},
		{"in-toto v0.1", attestation.SLSA, strings.Replace(provenance(binding.ArchiveSHA256, "https://build.example.com"), "/Statement/v1", "/Statement/v0.1", 1), attestation.ErrFormat},
		{"wrong provenance predicate", attestation.SLSA, strings.Replace(provenance(binding.ArchiveSHA256, "https://build.example.com"), "/provenance/v1", "/something-else/v1", 1), attestation.ErrFormat},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := attestation.Submission{Binding: binding, Format: tt.format, Document: []byte(tt.document), KeyID: "ci-1"}
			if _, err := attestation.Sign(s, private); !errors.Is(err, tt.want) {
				t.Fatalf("signing returned %v, want %v", err, tt.want)
			}
			s.Signature = signUnchecked(t, s, private)
			if _, err := attestation.Verify(s, binding, trust); !errors.Is(err, tt.want) {
				t.Fatalf("verification returned %v, want %v", err, tt.want)
			}
		})
	}
	bad := binding
	bad.OS = "linux"
	if _, err := attestation.Sign(attestation.Submission{Binding: bad, Format: attestation.CycloneDX, Document: []byte(cyclonedx), KeyID: "ci-1"}, private); !errors.Is(err, attestation.ErrBinding) {
		t.Fatalf("single platform coordinate accepted: %v", err)
	}
}

func TestWireRejectsUnknownDuplicateMissingAndNonStringFields(t *testing.T) {
	_, private := keypair(t)
	s := signed(t, binding(), attestation.CycloneDX, "ci-1", cyclonedx, private)
	wire, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ from, to string }{
		{`"key_id":"ci-1"`, `"key_id":"ci-1","key_id":"ci-1"`},
		{`"key_id":"ci-1"`, `"origin_key":"ci-1"`},
		{`"key_id":"ci-1"`, `"key_id":"ci-1","public_key":"untrusted"`},
		{`"key_id":"ci-1"`, `"key_id":"ci-1","os":null`},
		{`"key_id":"ci-1"`, `"key_id":"ci-1","arch":17`},
		{`"key_id":"ci-1",`, ``},
	} {
		var decoded attestation.Submission
		candidate := bytes.Replace(wire, []byte(tt.from), []byte(tt.to), 1)
		if bytes.Equal(candidate, wire) {
			t.Fatal("negative control did not alter the envelope")
		}
		if err := json.Unmarshal(candidate, &decoded); !errors.Is(err, attestation.ErrFormat) {
			t.Fatalf("invalid envelope accepted: %v", err)
		}
	}
}

func binding() attestation.Binding {
	return attestation.Binding{Namespace: "infra", ReleaseID: shaDigest([]byte("module 1.0")), ArchiveSHA256: shaDigest([]byte("admitted artifact bytes"))}
}

func provenance(sha256, origin string) string {
	return fmt.Sprintf(`{
  "_type":"https://in-toto.io/Statement/v1",
  "predicateType":"https://slsa.dev/provenance/v1",
  "subject":[{"name":"archive.zip","digest":{"sha256":%q}},{"name":"other.zip","digest":{"sha256":%q}}],
  "predicate":{"buildDefinition":{"buildType":%q,"externalParameters":{"ref":"main"},"resolvedDependencies":[{"uri":%q,"digest":{"gitCommit":"c237bd4"}}]},"runDetails":{"builder":{"id":%q}}}
}`, sha256, shaDigest([]byte("another output")), origin+"/build", origin+"/source", origin+"/runner")
}

func signed(t *testing.T, binding attestation.Binding, format attestation.Format, keyID, document string, private ed25519.PrivateKey) attestation.Submission {
	t.Helper()
	s, err := attestation.Sign(attestation.Submission{Binding: binding, Format: format, Document: []byte(document), KeyID: keyID}, private)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func trustFor(namespace, id string, public ed25519.PublicKey) attestation.Trust {
	return attestation.Trust{namespace: {id: public}}
}

func shaDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func signUnchecked(t *testing.T, s attestation.Submission, priv ed25519.PrivateKey) []byte {
	t.Helper()
	message := struct {
		attestation.Binding
		Format         attestation.Format `json:"format"`
		DocumentSHA256 string             `json:"document_sha256"`
		KeyID          string             `json:"key_id"`
	}{s.Binding, s.Format, shaDigest(s.Document), s.KeyID}
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(priv, append([]byte("infracairn-artifact-attestation-v1\x00"), encoded...))
}
