package molt

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const maxArchiveEntries = 10000

// Extract safely extracts archivePath (or copies a raw binary) into destDir,
// rejecting zip-slip traversal, absolute paths, and escaping symlinks while
// enforcing maxBytes and a maximum entry count across all extracted content.
// Returns the path to the extracted target binary inside destDir.
func Extract(archivePath, destDir string, format AssetFormat, binaryName string, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxExtractSize
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", fmt.Errorf("creating extract dir: %w", err)
	}

	switch format {
	case AssetFormatRaw, "":
		return extractRaw(archivePath, destDir, binaryName, maxBytes)
	case AssetFormatTarGz:
		if err := extractTarGz(archivePath, destDir, maxBytes); err != nil {
			return "", err
		}
	case AssetFormatZip:
		if err := extractZip(archivePath, destDir, maxBytes); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("molt: unsupported archive format %q", format)
	}

	return findExtractedBinary(destDir, binaryName)
}

func extractRaw(srcPath, destDir, binaryName string, maxBytes int64) (string, error) {
	name := sanitizeBaseName(binaryName)
	if name == "" {
		name = sanitizeBaseName(filepath.Base(srcPath))
	}
	if name == "" {
		name = "binary"
	}

	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = src.Close() }()

	var magic [6]byte
	n, err := io.ReadFull(src, magic[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		return "", fmt.Errorf("molt: %s is a gzip archive, not a raw executable; refusing to install it", filepath.Base(srcPath))
	}
	if n >= 4 && magic[0] == 'P' && magic[1] == 'K' &&
		((magic[2] == 0x03 && magic[3] == 0x04) || (magic[2] == 0x05 && magic[3] == 0x06) || (magic[2] == 0x07 && magic[3] == 0x08)) {
		return "", fmt.Errorf("molt: %s is a zip archive, not a raw executable; refusing to install it", filepath.Base(srcPath))
	}
	if n >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h' {
		return "", fmt.Errorf("molt: %s is an unsupported compressed archive (bzip2), not a raw executable; refusing to install it", filepath.Base(srcPath))
	}
	if n >= 6 && magic[0] == 0xfd && magic[1] == '7' && magic[2] == 'z' && magic[3] == 'X' && magic[4] == 'Z' && magic[5] == 0x00 {
		return "", fmt.Errorf("molt: %s is an unsupported compressed archive (xz), not a raw executable; refusing to install it", filepath.Base(srcPath))
	}

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	dst, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	copyBuf := make([]byte, 32*1024)
	_, copyErr := copyExtractBounded(dst, src, maxBytes, copyBuf)
	closeErr := dst.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return filepath.Join(destDir, name), nil
}

func extractTarGz(archivePath, destDir string, maxBytes int64) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("opening gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(&streamLimitReader{r: gz, limit: maxBytes})
	var total int64
	entries := 0
	copyBuf := make([]byte, 32*1024)
	createdDirs := make(map[string]struct{})

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar header: %w", err)
		}

		// Ignore PAX metadata headers.
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		entries++
		if entries > maxArchiveEntries {
			return fmt.Errorf("%w: archive exceeds %d entries", ErrExtractTooLarge, maxArchiveEntries)
		}

		rel, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(root, rel, createdDirs); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > maxBytes-total {
				return fmt.Errorf("%w: limit %d bytes", ErrExtractTooLarge, maxBytes)
			}
			if err := mkdirAllRoot(root, path.Dir(rel), createdDirs); err != nil {
				return err
			}
			mode := fs.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}
			out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			n, copyErr := copyExtractBounded(out, tr, maxBytes-total, copyBuf)
			closeErr := out.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			total += n
		case tar.TypeSymlink, tar.TypeLink:
			if err := validateLinkTarget(rel, hdr.Linkname, hdr.Typeflag == tar.TypeLink); err != nil {
				return err
			}
			// Safe intra-archive links are ignored rather than materialized on disk
			// so subsequent archive entries cannot chain through a created symlink.
		default:
			return fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrUnsafeArchivePath, hdr.Typeflag, hdr.Name)
		}
	}
	return nil
}

func extractZip(archivePath, destDir string, maxBytes int64) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("opening zip archive: %w", err)
	}
	defer func() { _ = zr.Close() }()

	if len(zr.File) > maxArchiveEntries {
		return fmt.Errorf("%w: archive exceeds %d entries", ErrExtractTooLarge, maxArchiveEntries)
	}

	root, err := os.OpenRoot(destDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	var total int64
	copyBuf := make([]byte, 32*1024)
	createdDirs := make(map[string]struct{})
	for _, zf := range zr.File {
		rel, err := validateArchiveEntryPath(zf.Name)
		if err != nil {
			return err
		}
		if rel == "." {
			continue
		}

		if zf.FileInfo().IsDir() {
			if err := mkdirAllRoot(root, rel, createdDirs); err != nil {
				return err
			}
			continue
		}

		if zf.Mode()&os.ModeSymlink != 0 {
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			linkBytes, readErr := readBounded(rc, 4096)
			_ = rc.Close()
			if readErr != nil {
				return readErr
			}
			if err := validateLinkTarget(rel, string(linkBytes), false); err != nil {
				return err
			}
			continue
		}

		if err := mkdirAllRoot(root, path.Dir(rel), createdDirs); err != nil {
			return err
		}

		rc, err := zf.Open()
		if err != nil {
			return err
		}
		mode := zf.Mode().Perm()
		if mode == 0 {
			mode = 0o644
		}
		out, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := copyExtractBounded(out, rc, maxBytes-total, copyBuf)
		closeOut := out.Close()
		closeIn := rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOut != nil {
			return closeOut
		}
		if closeIn != nil {
			return closeIn
		}
		total += n
	}
	return nil
}

type writerOnly struct {
	io.Writer
}

// streamLimitReader fails with ErrExtractTooLarge once the total bytes read from
// r exceed limit, bounding the whole decompressed tar stream (headers included),
// not just extracted regular-file content.
type streamLimitReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (l *streamLimitReader) Read(p []byte) (int, error) {
	if l.read > l.limit {
		return 0, ErrExtractTooLarge
	}
	if rem := l.limit + 1 - l.read; int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		return n, ErrExtractTooLarge
	}
	return n, err
}

func copyExtractBounded(dst io.Writer, src io.Reader, remaining int64, buf []byte) (int64, error) {
	if remaining < 0 {
		return 0, ErrExtractTooLarge
	}
	// Wrap dst so io.CopyBuffer uses buf instead of deferring to
	// (*os.File).ReadFrom, which allocates a fresh buffer per entry.
	n, err := io.CopyBuffer(writerOnly{dst}, io.LimitReader(src, remaining+1), buf)
	if err != nil {
		return n, err
	}
	if n > remaining {
		return n, ErrExtractTooLarge
	}
	return n, nil
}

func validateArchiveEntryPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: empty or NUL path %q", ErrUnsafeArchivePath, raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafeArchivePath, raw)
	}
	// Reject ':' in any path segment (Windows drive letters and NTFS Alternate Data Streams).
	if strings.ContainsRune(raw, ':') {
		return "", fmt.Errorf("%w: colon not permitted in archive path %q", ErrUnsafeArchivePath, raw)
	}

	slash := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal in %q", ErrUnsafeArchivePath, raw)
		}
	}

	cleaned := path.Clean(slash)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: escaping path %q", ErrUnsafeArchivePath, raw)
	}
	return cleaned, nil
}

func validateLinkTarget(entryRel, linkTarget string, isHardlink bool) error {
	if linkTarget == "" || strings.ContainsRune(linkTarget, '\x00') {
		return fmt.Errorf("%w: invalid link target %q", ErrUnsafeArchivePath, linkTarget)
	}
	if strings.HasPrefix(linkTarget, "/") || strings.HasPrefix(linkTarget, "\\") {
		return fmt.Errorf("%w: absolute link target %q", ErrUnsafeArchivePath, linkTarget)
	}
	if strings.ContainsRune(linkTarget, ':') {
		return fmt.Errorf("%w: colon not permitted in link target %q", ErrUnsafeArchivePath, linkTarget)
	}

	normTarget := strings.ReplaceAll(linkTarget, "\\", "/")
	var resolved string
	if isHardlink {
		resolved = path.Clean(normTarget)
	} else {
		baseDir := path.Dir(entryRel)
		resolved = path.Clean(path.Join(baseDir, normTarget))
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return fmt.Errorf("%w: escaping link %q -> %q", ErrUnsafeArchivePath, entryRel, linkTarget)
	}
	return nil
}

func mkdirAllRoot(root *os.Root, rel string, created map[string]struct{}) error {
	if rel == "" || rel == "." {
		return nil
	}
	if _, ok := created[rel]; ok {
		return nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		if _, ok := created[cur]; ok {
			continue
		}
		if err := root.Mkdir(cur, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		created[cur] = struct{}{}
	}
	return nil
}

func sanitizeBaseName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	name = strings.ReplaceAll(name, "\\", "/")
	base := path.Base(name)
	if base == "." || base == ".." || base == "/" {
		return ""
	}
	return base
}

func findExtractedBinary(destDir, binaryName string) (string, error) {
	wantExact := make(map[string]bool)
	if b := sanitizeBaseName(binaryName); b != "" {
		wantExact[strings.ToLower(b)] = true
		if !strings.HasSuffix(strings.ToLower(b), ".exe") {
			wantExact[strings.ToLower(b)+".exe"] = true
		}
	}

	var exactMatches []string
	var execCandidates []string
	var regularFiles []string

	err := filepath.WalkDir(destDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		regularFiles = append(regularFiles, p)
		baseLower := strings.ToLower(d.Name())
		if wantExact[baseLower] {
			exactMatches = append(exactMatches, p)
		}
		if info.Mode().Perm()&0o111 != 0 || strings.HasSuffix(baseLower, ".exe") {
			execCandidates = append(execCandidates, p)
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	if len(exactMatches) > 0 {
		return pickShortest(exactMatches), nil
	}
	if len(execCandidates) == 1 {
		return execCandidates[0], nil
	}
	if len(regularFiles) == 1 {
		return regularFiles[0], nil
	}
	return "", fmt.Errorf("%w: could not locate binary %q in archive", ErrTargetNotFound, binaryName)
}

func pickShortest(paths []string) string {
	best := paths[0]
	for _, p := range paths[1:] {
		if len(p) < len(best) {
			best = p
		}
	}
	return best
}
