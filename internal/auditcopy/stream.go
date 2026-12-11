package auditcopy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"
	"strings"
)

type envelope struct {
	Manifest  Manifest `json:"manifest"`
	Signature []byte   `json:"signature"`
}

// Export consumes the source once and emits a signed archive. The event body
// is staged in a private temporary file before publication. A caller writing
// to disk should publish its output only after Export succeeds.
func Export(ctx context.Context, w io.Writer, selection Selection, source Source, signer Signer) (Manifest, error) {
	if source == nil || w == nil || !idPattern.MatchString(selection.Registry) || !validTime(selection.Cutoff.UTC()) {
		return Manifest{}, fmt.Errorf("%w: catalog selection, source and output are required", ErrFormat)
	}
	if !idPattern.MatchString(signer.KeyID) || len(signer.PrivateKey) != ed25519.PrivateKeySize ||
		!bytes.Equal(signer.PrivateKey, ed25519.NewKeyFromSeed(signer.PrivateKey.Seed())) {
		return Manifest{}, fmt.Errorf("%w: invalid audit signing key", ErrTrust)
	}
	namespaces, err := normalizedNamespaces(selection.Namespaces)
	if err != nil {
		return Manifest{}, err
	}
	manifest := Manifest{Schema: SchemaVersion, Registry: selection.Registry, Namespaces: namespaces,
		Cutoff: selection.Cutoff.UTC(), SignerKeyID: signer.KeyID}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	tmp, err := os.CreateTemp("", "infracairn-audit-export-*")
	if err != nil {
		return Manifest{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	stream := newStream(manifest, tmp)
	var visitorErr error
	sourceErr := source(ctx, func(event Event) error {
		if visitorErr == nil {
			visitorErr = appendEvent(ctx, stream, event)
		}
		return visitorErr
	})
	if err := errors.Join(sourceErr, visitorErr, ctx.Err()); err != nil {
		return Manifest{}, err
	}
	manifest.Count, manifest.EventsSHA256 = stream.count, stream.digest()
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return Manifest{}, err
	}
	message, err := signatureMessage(manifest)
	if err != nil {
		return Manifest{}, err
	}
	line, err := jsonLine(envelope{Manifest: manifest, Signature: ed25519.Sign(signer.PrivateKey, message)})
	if err != nil {
		return Manifest{}, err
	}
	if len(line) > maxHeader {
		return Manifest{}, fmt.Errorf("%w: archive header exceeds its limit", ErrFormat)
	}
	if err := writeLine(w, line); err != nil {
		return Manifest{}, err
	}
	if _, err := io.Copy(w, withContext{ctx, tmp}); err != nil {
		return Manifest{}, err
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func appendEvent(ctx context.Context, stream *eventStream, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	event.Time = event.Time.UTC()
	line, err := jsonLine(event)
	if err != nil {
		return fmt.Errorf("%w: encode event: %w", ErrFormat, err)
	}
	return stream.append(event, line)
}

// Verify authenticates the exact scope, trusted checkpoint and complete
// stream. It discards the events after checking them.
func Verify(ctx context.Context, r io.Reader, trust Trust) (Manifest, error) {
	return verify(ctx, r, trust, io.Discard)
}

// Inspect calls visit only after the entire archive has passed verification.
// It uses a private temporary file to keep verified records available during
// iteration without storing the whole backup in memory.
func Inspect(ctx context.Context, r io.Reader, trust Trust, visit func(Event) error) (Manifest, error) {
	if visit == nil {
		return Manifest{}, errors.New("audit inspection requires an event consumer")
	}
	tmp, err := os.CreateTemp("", "infracairn-audit-inspect-*")
	if err != nil {
		return Manifest{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	manifest, err := verify(ctx, r, trust, tmp)
	if err != nil {
		return Manifest{}, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return Manifest{}, err
	}
	reader := bufio.NewReaderSize(withContext{ctx, tmp}, MaxEventBytes)
	for i := 0; i < manifest.Count; i++ {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		line, err := readLine(reader, MaxEventBytes)
		if err != nil {
			return Manifest{}, err
		}
		event, err := decodeEvent(line)
		if err != nil {
			return Manifest{}, err
		}
		if err := visit(event); err != nil {
			return Manifest{}, err
		}
	}
	return manifest, ctx.Err()
}

func verify(ctx context.Context, input io.Reader, trust Trust, events io.Writer) (Manifest, error) {
	if input == nil {
		return Manifest{}, fmt.Errorf("%w: readable archive required", ErrFormat)
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	reader := bufio.NewReaderSize(withContext{ctx, input}, maxHeader)
	line, err := readLine(reader, maxHeader)
	if err != nil {
		return Manifest{}, err
	}
	manifest, err := decodeManifest(line, trust)
	if err != nil {
		return Manifest{}, err
	}
	stream := newStream(manifest, events)
	for i := 0; i < manifest.Count; i++ {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		line, err := readLine(reader, MaxEventBytes)
		if err != nil {
			return Manifest{}, err
		}
		event, err := decodeEvent(line)
		if err != nil {
			return Manifest{}, err
		}
		if err := stream.append(event, line); err != nil {
			return Manifest{}, err
		}
	}
	if _, err := reader.ReadByte(); err == nil {
		return Manifest{}, fmt.Errorf("%w: unexpected data after the declared events", ErrFormat)
	} else if !errors.Is(err, io.EOF) {
		return Manifest{}, fmt.Errorf("%w: read archive end: %w", ErrFormat, err)
	}
	if stream.digest() != manifest.EventsSHA256 {
		return Manifest{}, ErrDigest
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func decodeManifest(line []byte, trust Trust) (Manifest, error) {
	var record envelope
	if err := json.Unmarshal(line, &record); err != nil {
		return Manifest{}, fmt.Errorf("%w: malformed audit archive header", ErrFormat)
	}
	m := record.Manifest
	m.Cutoff = m.Cutoff.UTC()
	record.Manifest = m
	if err := m.validate(); err != nil {
		return Manifest{}, err
	}
	if !canonicalLine(line, record) {
		return Manifest{}, fmt.Errorf("%w: expected canonical audit archive header", ErrFormat)
	}
	names, err := normalizedNamespaces(trust.Namespaces)
	if err != nil || trust.Registry != m.Registry || !slices.Equal(names, m.Namespaces) {
		return Manifest{}, ErrTrust
	}
	publicKey := trust.Keys[m.SignerKeyID]
	message, err := signatureMessage(m)
	if err != nil {
		return Manifest{}, err
	}
	if len(publicKey) != ed25519.PublicKeySize || bytes.Equal(publicKey, make([]byte, ed25519.PublicKeySize)) ||
		!ed25519.Verify(publicKey, message, record.Signature) {
		return Manifest{}, ErrTrust
	}
	if m.CheckpointSHA256() != trust.CheckpointSHA256 {
		return Manifest{}, ErrMarker
	}
	return m, nil
}

func signatureMessage(m Manifest) ([]byte, error) {
	body, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: encode signed manifest: %w", ErrFormat, err)
	}
	return append([]byte(signatureDomain), body...), nil
}

func decodeEvent(line []byte) (Event, error) {
	var event Event
	if err := json.Unmarshal(line, &event); err != nil {
		return Event{}, fmt.Errorf("%w: malformed audit event", ErrFormat)
	}
	event.Time = event.Time.UTC()
	if !canonicalLine(line, event) {
		return Event{}, fmt.Errorf("%w: expected canonical audit event", ErrFormat)
	}
	return event, nil
}

type eventStream struct {
	manifest Manifest
	body     io.Writer
	hash     hash.Hash
	ids      map[string]struct{}
	previous Event
	count    int
	bytes    int64
}

func newStream(manifest Manifest, body io.Writer) *eventStream {
	return &eventStream{manifest: manifest, body: body, hash: sha256.New(), ids: make(map[string]struct{})}
}

func (s *eventStream) append(event Event, line []byte) error {
	if s.count >= MaxEvents || len(line) > MaxEventBytes || s.bytes+int64(len(line)) > MaxBodyBytes {
		return fmt.Errorf("%w: audit stream exceeds its limits", ErrFormat)
	}
	if err := event.validate(); err != nil {
		return err
	}
	if _, permitted := slices.BinarySearch(s.manifest.Namespaces, event.Namespace); !permitted {
		return ErrTrust
	}
	if _, exists := s.ids[event.ID]; exists || event.Time.After(s.manifest.Cutoff) || (s.count > 0 && compareEvents(s.previous, event) >= 0) {
		return fmt.Errorf("%w: duplicate, unordered or post-cutoff audit event", ErrFormat)
	}
	if err := writeLine(s.body, line); err != nil {
		return err
	}
	s.hash.Write(line)
	s.ids[event.ID] = struct{}{}
	s.previous = event
	s.count++
	s.bytes += int64(len(line))
	return nil
}

func (s *eventStream) digest() string { return hex.EncodeToString(s.hash.Sum(nil)) }

func compareEvents(a, b Event) int {
	if order := strings.Compare(a.Namespace, b.Namespace); order != 0 {
		return order
	}
	if order := a.Time.Compare(b.Time); order != 0 {
		return order
	}
	return strings.Compare(a.ID, b.ID)
}

func readLine(reader *bufio.Reader, limit int) ([]byte, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > limit {
		if err != nil {
			return nil, fmt.Errorf("%w: read complete bounded audit record: %w", ErrFormat, err)
		}
		return nil, fmt.Errorf("%w: audit record exceeds %d bytes", ErrFormat, limit)
	}
	return line, nil
}

func jsonLine(value any) ([]byte, error) {
	line, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(line, '\n'), nil
}

func canonicalLine(line []byte, value any) bool {
	canonical, err := jsonLine(value)
	return err == nil && bytes.Equal(canonical, line)
}

func writeLine(w io.Writer, line []byte) error {
	n, err := w.Write(line)
	if err == nil && n != len(line) {
		return io.ErrShortWrite
	}
	return err
}

type withContext struct {
	ctx context.Context
	in  io.Reader
}

func (r withContext) Read(dst []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(dst)
}
