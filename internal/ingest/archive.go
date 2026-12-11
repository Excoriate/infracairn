package ingest

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	maxUploadBytes           = 1 << 30
	maxModuleInputBytes      = 128 << 20
	maxModuleExpandedBytes   = 512 << 20
	maxProviderExpandedBytes = 2 << 30
	maxArchiveEntries        = 4096
	maxArchiveNameBytes      = 512
	// A tar stream also contains headers, PAX records, and data padding.
	maxTarStreamBytes = maxModuleExpandedBytes + 8<<20
)

type archiveMember struct {
	name string
	mode fs.FileMode
	size int64
}

type visitMember func(archiveMember, io.Reader) error

func inspectZIP(ctx context.Context, input Input, expandedLimit int64, visit visitMember) error {
	f, err := openInput(input)
	if err != nil {
		return err
	}
	defer f.Close()

	z, err := OpenCheckedZIP(f, input.Size, maxArchiveEntries, 4<<20)
	if err != nil {
		return err
	}
	entries := newEntries(expandedLimit)
	for _, entry := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.UncompressedSize64 > uint64(expandedLimit) {
			return invalid("ZIP member exceeds the expanded size limit")
		}
		member, err := entries.add(entry.Name, entry.Mode(), int64(entry.UncompressedSize64))
		if err != nil {
			return err
		}
		if member.mode.IsDir() {
			continue
		}
		body, err := entry.Open()
		if err != nil {
			return invalid("ZIP member cannot be opened")
		}
		err = inspectMember(ctx, member, body, visit)
		if closeErr := body.Close(); err == nil && closeErr != nil {
			err = invalid("ZIP member cannot be closed")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// OpenCheckedZIP validates the bounded directory before archive/zip allocates
// its entry list. The caller supplies limits, owns the source, and still
// validates members against its archive profile.
func OpenCheckedZIP(source io.ReaderAt, size int64, maxEntries int, maxDirectoryBytes int64) (*zip.Reader, error) {
	expected, err := zipDirectoryCount(source, size, maxEntries, maxDirectoryBytes)
	if err != nil {
		return nil, err
	}
	archive, err := zip.NewReader(source, size)
	if err != nil || len(archive.File) != expected {
		return nil, invalid("ZIP directory is malformed or unreadable")
	}
	return archive, nil
}

// zipDirectoryCount bounds allocations made inside zip.NewReader before it
// returns its file list. Only single-disk, non-ZIP64 streams fit this upload
// profile. The standard library still decodes the ZIP and validates member CRCs.
func zipDirectoryCount(r io.ReaderAt, size int64, maxEntries int, maxDirectoryBytes int64) (int, error) {
	const (
		endBytes       = 22
		maxComment     = 65535
		directoryMagic = 0x06054b50
	)
	if size < endBytes {
		return 0, invalid("ZIP directory is missing")
	}
	tail := make([]byte, min(size, endBytes+maxComment))
	if _, err := r.ReadAt(tail, size-int64(len(tail))); err != nil {
		return 0, invalid("ZIP directory cannot be read")
	}
	for i := len(tail) - endBytes; i >= 0; i-- {
		end := tail[i:]
		if binary.LittleEndian.Uint32(end) != directoryMagic || int(binary.LittleEndian.Uint16(end[20:])) != len(end)-endBytes {
			continue
		}
		disk := binary.LittleEndian.Uint16(end[4:])
		directoryDisk := binary.LittleEndian.Uint16(end[6:])
		recordsOnDisk := binary.LittleEndian.Uint16(end[8:])
		records := binary.LittleEndian.Uint16(end[10:])
		directorySize := int64(binary.LittleEndian.Uint32(end[12:]))
		directoryOffset := int64(binary.LittleEndian.Uint32(end[16:]))
		if disk != 0 || directoryDisk != 0 || recordsOnDisk != records || records == 0 || int(records) > maxEntries ||
			directorySize > maxDirectoryBytes || directorySize < int64(records)*46 ||
			directoryOffset+directorySize != size-int64(len(end)) {
			return 0, invalid("ZIP directory exceeds limits or uses an unsupported format")
		}
		if err := validateZIPDirectory(r, directoryOffset, directorySize, int(records)); err != nil {
			return 0, err
		}
		return int(records), nil
	}
	return 0, invalid("ZIP directory terminator is missing")
}

// Verify actual central directory record count before the standard reader allocates.
func validateZIPDirectory(r io.ReaderAt, offset, size int64, count int) error {
	const headerBytes = 46
	end := offset + size
	var header [headerBytes]byte
	for range count {
		if offset > end-headerBytes {
			return invalid("ZIP directory record is truncated")
		}
		if _, err := r.ReadAt(header[:], offset); err != nil || binary.LittleEndian.Uint32(header[:]) != 0x02014b50 {
			return invalid("ZIP directory record is unreadable")
		}
		nameBytes := int64(binary.LittleEndian.Uint16(header[28:]))
		extraBytes := int64(binary.LittleEndian.Uint16(header[30:]))
		commentBytes := int64(binary.LittleEndian.Uint16(header[32:]))
		if nameBytes == 0 || nameBytes > maxArchiveNameBytes || binary.LittleEndian.Uint16(header[34:]) != 0 {
			return invalid("ZIP directory contains an unsupported member")
		}
		offset += headerBytes + nameBytes + extraBytes + commentBytes
	}
	if offset != end {
		return invalid("ZIP directory record count does not match its contents")
	}
	return nil
}

func inspectTarGzip(ctx context.Context, input Input, visit visitMember) error {
	f, err := openInput(input)
	if err != nil {
		return err
	}
	defer f.Close()

	compressed := bufio.NewReader(contextReader{ctx, f})
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return invalid("gzip stream is unreadable")
	}
	defer gz.Close()
	gz.Multistream(false)
	stream := &io.LimitedReader{R: gz, N: maxTarStreamBytes + 1}
	entries := newEntries(maxModuleExpandedBytes)
	reader := tar.NewReader(stream)
	seenPAX := false
	for {
		head, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return invalid("tar header is malformed or truncated")
		}
		if head.Typeflag == tar.TypeXGlobalHeader {
			// git archive records its source object in an initial comment.
			// Accept that metadata without using it as provenance or a file.
			comment := head.PAXRecords["comment"]
			if seenPAX || entries.count != 0 || len(head.PAXRecords) != 1 || !validGitObjectID(comment) {
				return invalid("unsupported global tar metadata")
			}
			seenPAX = true
			continue
		}
		if head.Typeflag != tar.TypeReg && head.Typeflag != tar.TypeDir {
			return invalid("tar member must be a regular file or directory")
		}
		for key := range head.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") || key == "SCHILY.realsize" {
				return invalid("sparse tar members are unsupported")
			}
		}
		member, err := entries.add(head.Name, head.FileInfo().Mode(), head.Size)
		if err != nil {
			return err
		}
		if !member.mode.IsDir() {
			if err := inspectMember(ctx, member, reader, visit); err != nil {
				return err
			}
		}
	}
	// Tar can stop after its end marker while gzip still contains block padding.
	// Drain only zero padding and reach the gzip footer to verify its checksum.
	_, err = io.Copy(zeroPadding{}, stream)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || stream.N == 0 {
		return invalid("invalid tar padding or gzip checksum")
	}
	if _, err := compressed.Peek(1); err != io.EOF {
		return invalid("unexpected data after gzip member")
	}
	return nil
}

func validGitObjectID(comment string) bool {
	if (len(comment) != 40 && len(comment) != 64) || strings.ToLower(comment) != comment {
		return false
	}
	_, err := hex.DecodeString(comment)
	return err == nil
}

type zeroPadding struct{}

func (zeroPadding) Write(p []byte) (int, error) {
	for _, b := range p {
		if b != 0 {
			return 0, invalid("unexpected data after tar end marker")
		}
	}
	return len(p), nil
}

func inspectMember(ctx context.Context, member archiveMember, body io.Reader, visit visitMember) error {
	// Read one extra byte to distinguish an overstated stream from a complete,
	// correctly sized member. ZIP verifies CRC on reaching a member's end.
	checked := &io.LimitedReader{R: contextReader{ctx, body}, N: member.size + 1}
	if err := visit(member, checked); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, checked); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return invalid("archive member is corrupt")
	}
	if checked.N != 1 {
		return invalid("archive member differs from its declared size")
	}
	return nil
}

type entryKind struct {
	directory bool
	explicit  bool
	name      string
}

type archiveEntries struct {
	paths     map[string]entryKind
	count     int
	remaining int64
}

func newEntries(limit int64) *archiveEntries {
	return &archiveEntries{paths: make(map[string]entryKind), remaining: limit}
}

func (a *archiveEntries) add(raw string, mode fs.FileMode, size int64) (archiveMember, error) {
	a.count++
	if a.count > maxArchiveEntries || size < 0 || size > a.remaining {
		return archiveMember{}, invalid("archive exceeds the entry or expanded size limit")
	}
	if !mode.IsRegular() && !mode.IsDir() || mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 ||
		(mode.IsDir() && size != 0) {
		return archiveMember{}, invalid("archive member must be a plain regular file or directory")
	}
	a.remaining -= size
	name, err := cleanArchiveName(raw, mode.IsDir())
	if err != nil {
		return archiveMember{}, err
	}
	entry := archiveMember{name: name, mode: mode, size: size}
	key := folded(name)
	prior, ok := a.paths[key]
	if ok && (prior.explicit || !mode.IsDir() || prior.name != name) {
		return archiveMember{}, invalid("archive contains conflicting member paths")
	}
	for p := path.Dir(name); p != "."; p = path.Dir(p) {
		key := folded(p)
		if parent, ok := a.paths[key]; ok {
			if !parent.directory || parent.name != p {
				return archiveMember{}, invalid("archive contains conflicting parent directories")
			}
			break
		}
		a.paths[key] = entryKind{directory: true, name: p}
	}
	a.paths[key] = entryKind{directory: mode.IsDir(), explicit: true, name: name}
	return entry, nil
}

func folded(name string) string {
	return strings.ToLower(norm.NFC.String(name))
}

func cleanArchiveName(raw string, directory bool) (string, error) {
	if len(raw) > maxArchiveNameBytes || !utf8.ValidString(raw) || strings.ContainsAny(raw, "\\:*?\"<>|") ||
		strings.ContainsFunc(raw, unicode.IsControl) {
		return "", invalid("archive contains a nonportable member path")
	}
	if directory && (raw == "." || raw == "./") {
		return ".", nil
	}
	name := strings.TrimPrefix(raw, "./")
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || name == "." || name == ".." || path.IsAbs(name) || path.Clean(name) != name || strings.HasPrefix(name, "../") {
		return "", invalid("archive contains a noncanonical member path")
	}
	for part := range strings.SplitSeq(name, "/") {
		if len(part) > 255 || windowsDevice(part) || strings.TrimRight(part, ". ") != part {
			return "", invalid("archive contains a nonportable member path")
		}
	}
	return name, nil
}

func windowsDevice(part string) bool {
	base, _, _ := strings.Cut(strings.ToUpper(part), ".")
	base = strings.TrimRight(base, " ")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	prefix, suffix := "", ""
	if len(base) >= 3 {
		prefix, suffix = base[:3], base[3:]
	}
	return (prefix == "COM" || prefix == "LPT") && suffix != "" &&
		(len(suffix) == 1 && suffix[0] >= '0' && suffix[0] <= '9' || suffix == "¹" || suffix == "²" || suffix == "³")
}
