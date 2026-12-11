package bundle

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/Excoriate/infracairn/internal/blob"
	"github.com/Excoriate/infracairn/internal/ingest"
)

const (
	manifestName     = "manifest.json"
	signatureName    = "manifest.ed25519.json"
	signaturePurpose = "infracairn-bundle-v1\x00"
	maxSignatureSize = 1024
	tarBlockSize     = 512
)

type signatureRecord struct {
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
}

// Export writes a canonical bundle and verifies bytes as they are written.
// When writing a file, the caller should use a temporary path and only rename
// it into place after Export succeeds. No data is published by this package.
func Export(ctx context.Context, w io.Writer, src blob.Store, manifest Manifest, signer Signer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || src == nil {
		return fmt.Errorf("%w: writable output and source blob store are required", ErrFormat)
	}
	if !safeID.MatchString(signer.KeyID) || len(signer.PrivateKey) != ed25519.PrivateKeySize ||
		!bytes.Equal(signer.PrivateKey, ed25519.NewKeyFromSeed(signer.PrivateKey.Seed())) {
		return fmt.Errorf("%w: a valid signing key ID/key pair is required", ErrTrust)
	}
	objects, err := manifest.validate()
	if err != nil {
		return err
	}
	data, err := json.Marshal(manifest.normalize())
	if err != nil || len(data) > MaxManifestSize {
		return fmt.Errorf("%w: manifest encoding failed or exceeded its limit", ErrFormat)
	}
	signature, err := json.Marshal(signatureRecord{signer.KeyID, ed25519.Sign(signer.PrivateKey, signable(data))})
	if err != nil {
		return fmt.Errorf("%w: encode signature", ErrFormat)
	}
	tw := tar.NewWriter(w)
	if err := writeRecord(tw, manifestName, data); err != nil {
		return err
	}
	if err := writeRecord(tw, signatureName, signature); err != nil {
		return err
	}
	for _, object := range objects {
		if err := exportBlob(ctx, tw, src, object); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrBlob, object.digest, err)
		}
	}
	return tw.Close()
}

// Verify authenticates the complete transfer and reads all artifact bytes.
// It has no destination store and makes no catalog change.
func Verify(ctx context.Context, r io.Reader, trust Trust) (Manifest, error) {
	return read(ctx, r, nil, trust)
}

// Import authenticates the entire transfer and stages its content-addressed
// artifacts in dst. Failure may leave unreferenced immutable objects. The
// caller must authorize and atomically admit the returned manifest, and must
// continue enforcing the independently configured policy cutoff and expiry.
func Import(ctx context.Context, r io.Reader, dst blob.Store, trust Trust) (Manifest, error) {
	if dst == nil {
		return Manifest{}, fmt.Errorf("%w: destination blob store is required", ErrFormat)
	}
	return read(ctx, r, dst, trust)
}

func read(ctx context.Context, input io.Reader, dst blob.Store, trust Trust) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if input == nil {
		return Manifest{}, fmt.Errorf("%w: readable bundle is required", ErrFormat)
	}
	reader := archiveReader{contextReader{ctx, input}}
	raw, err := reader.record(manifestName, MaxManifestSize)
	if err != nil {
		return Manifest{}, err
	}
	sig, err := reader.record(signatureName, maxSignatureSize)
	if err != nil {
		return Manifest{}, err
	}

	var s signatureRecord
	if err := json.Unmarshal(sig, &s); err != nil || !safeID.MatchString(s.KeyID) || len(s.Signature) != ed25519.SignatureSize {
		return Manifest{}, fmt.Errorf("%w: malformed signature record", ErrFormat)
	}
	encoded, err := json.Marshal(s)
	if err != nil || !bytes.Equal(encoded, sig) {
		return Manifest{}, fmt.Errorf("%w: signature record is not canonical", ErrFormat)
	}
	k := trust.Keys[s.KeyID]
	if !validPublicKey(k) || !ed25519.Verify(k, signable(raw), s.Signature) {
		return Manifest{}, fmt.Errorf("%w: signer is not authorized or manifest signature does not match", ErrTrust)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: malformed manifest", ErrFormat)
	}
	if err := trust.CheckpointValid(m.Checkpoint); err != nil {
		return Manifest{}, err
	}
	objects, err := m.validate()
	if err != nil {
		return Manifest{}, err
	}
	canonical, err := json.Marshal(m.normalize())
	if err != nil || !bytes.Equal(raw, canonical) {
		return Manifest{}, fmt.Errorf("%w: manifest is not canonical", ErrFormat)
	}
	for _, object := range objects {
		if err := importBlob(ctx, reader, dst, object); err != nil {
			return Manifest{}, fmt.Errorf("%w: %s: %w", ErrBlob, object.digest, err)
		}
	}
	if err := reader.finish(); err != nil {
		return Manifest{}, err
	}
	m.signerID = s.KeyID
	publicKeySHA256 := sha256.Sum256(k)
	m.signerSHA256 = hex.EncodeToString(publicKeySHA256[:])
	return m, nil
}

func signable(raw []byte) []byte {
	return append([]byte(signaturePurpose), raw...)
}

func writeHeader(w *tar.Writer, name string, size int64) error {
	return w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: size, Format: tar.FormatUSTAR})
}

func writeRecord(w *tar.Writer, name string, body []byte) error {
	if err := writeHeader(w, name, int64(len(body))); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// V1 accepts exactly the USTAR subset the writer emits. Verify each header
// against the writer's encoding and all padding against zeros. This keeps
// metadata extensions and unaccounted trailing data outside the wire format.
type archiveReader struct{ in io.Reader }

func (r archiveReader) entry(name string, max int64) (int64, error) {
	var encoded [tarBlockSize]byte
	if _, err := io.ReadFull(r.in, encoded[:]); err != nil {
		return 0, fmt.Errorf("%w: expected %s: %w", ErrFormat, name, err)
	}
	h, err := tar.NewReader(bytes.NewReader(encoded[:])).Next()
	if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Format != tar.FormatUSTAR ||
		h.Size <= 0 || h.Size > max {
		return 0, fmt.Errorf("%w: expected regular bounded object %s", ErrFormat, name)
	}
	var canonical bytes.Buffer
	if err := writeHeader(tar.NewWriter(&canonical), name, h.Size); err != nil || !bytes.Equal(encoded[:], canonical.Bytes()) {
		return 0, fmt.Errorf("%w: noncanonical header for %s", ErrFormat, name)
	}
	return h.Size, nil
}

func (r archiveReader) record(name string, max int64) ([]byte, error) {
	n, err := r.entry(name, max)
	if err != nil {
		return nil, err
	}
	content := make([]byte, n)
	if _, err := io.ReadFull(r.in, content); err != nil {
		return nil, fmt.Errorf("%w: truncated %s: %w", ErrFormat, name, err)
	}
	if err := r.padding(n); err != nil {
		return nil, err
	}
	return content, nil
}

func (r archiveReader) padding(size int64) error {
	var zeros [tarBlockSize]byte
	missing := (tarBlockSize - size%tarBlockSize) % tarBlockSize
	if _, err := io.ReadFull(r.in, zeros[:missing]); err != nil {
		return fmt.Errorf("%w: truncated tar padding: %w", ErrFormat, err)
	}
	if zeros != [tarBlockSize]byte{} {
		return fmt.Errorf("%w: nonzero tar padding", ErrFormat)
	}
	return nil
}

func (r archiveReader) finish() error {
	var end [2 * tarBlockSize]byte
	if _, err := io.ReadFull(r.in, end[:]); err != nil {
		return fmt.Errorf("%w: missing end marker: %w", ErrFormat, err)
	}
	if end != [2 * tarBlockSize]byte{} {
		return fmt.Errorf("%w: expected end of archive", ErrFormat)
	}
	var beyond [1]byte
	if n, err := io.ReadFull(r.in, beyond[:]); n != 0 || err != io.EOF {
		if err != nil {
			return fmt.Errorf("%w: expected end of stream: %w", ErrFormat, err)
		}
		return fmt.Errorf("%w: unexpected trailing data", ErrFormat)
	}
	return nil
}

func exportBlob(ctx context.Context, tw *tar.Writer, src blob.Store, object object) error {
	in, err := src.Open(ctx, object.digest)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := writeHeader(tw, "blobs/"+object.digest, object.size); err != nil {
		return err
	}
	h := sha256.New()
	metadata, err := moduleSpool(object)
	if err != nil {
		return err
	}
	defer metadata.close()
	n, err := io.Copy(io.MultiWriter(tw, h, metadata.writer()), io.LimitReader(contextReader{ctx, in}, object.size+1))
	if err != nil {
		return err
	}
	if n != object.size || hex.EncodeToString(h.Sum(nil)) != object.digest {
		return errors.New("source object length or digest mismatch")
	}
	return metadata.compare(ctx, object)
}

func importBlob(ctx context.Context, r archiveReader, dst blob.Store, object object) error {
	n, err := r.entry("blobs/"+object.digest, object.size)
	if err != nil {
		return err
	}
	if n != object.size {
		return errors.New("declared object length differs from manifest")
	}
	h := sha256.New()
	metadata, err := moduleSpool(object)
	if err != nil {
		return err
	}
	defer metadata.close()
	stream := &countingReader{r: io.TeeReader(io.LimitReader(r.in, n), io.MultiWriter(h, metadata.writer()))}
	if dst == nil {
		_, err = io.Copy(io.Discard, stream)
	} else {
		err = dst.Put(ctx, object.digest, stream, object.size)
	}
	if err != nil {
		return err
	}
	if stream.n != n || hex.EncodeToString(h.Sum(nil)) != object.digest {
		return errors.New("transferred object length or digest mismatch")
	}
	if err := metadata.compare(ctx, object); err != nil {
		return err
	}
	return r.padding(n)
}

type inspectionSpool struct {
	file *os.File
}

func moduleSpool(object object) (inspectionSpool, error) {
	if len(object.modules) == 0 {
		return inspectionSpool{}, nil
	}
	f, err := os.CreateTemp("", "infracairn-bundle-module-*")
	if err != nil {
		return inspectionSpool{}, fmt.Errorf("create module inspection spool: %w", err)
	}
	return inspectionSpool{f}, nil
}

func (s inspectionSpool) writer() io.Writer {
	if s.file == nil {
		return io.Discard
	}
	return s.file
}

func (s inspectionSpool) compare(ctx context.Context, object object) error {
	if s.file == nil {
		return nil
	}
	input := ingest.Input{Path: s.file.Name(), Size: object.size}
	type key struct{ filename, directory string }
	type inspected struct {
		readme string
		body   []byte
	}
	results := map[key]inspected{}
	for _, m := range object.modules {
		id := key{m.Archive.Filename, m.ModuleSubdir}
		observed, ok := results[id]
		if !ok {
			readme, body, err := ingest.InspectModule(ctx, input, id.filename, id.directory)
			if err != nil {
				return fmt.Errorf("%w: cannot reproduce module metadata for %s", ErrClosure, m.ID())
			}
			observed = inspected{readme, body}
			results[id] = observed
		}
		if m.Readme != observed.readme || !bytes.Equal(m.Contract, observed.body) {
			return fmt.Errorf("%w: source-derived metadata differs for %s", ErrClosure, m.ID())
		}
	}
	return nil
}

func (s inspectionSpool) close() {
	if s.file != nil {
		_ = s.file.Close()
		_ = os.Remove(s.file.Name())
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (r *countingReader) Read(data []byte) (int, error) {
	n, err := r.r.Read(data)
	r.n += int64(n)
	return n, err
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(data)
}
