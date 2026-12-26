package molt

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeTarGz(t *testing.T, path string, entries []struct {
	hdr  *tar.Header
	body []byte
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar.gz: %v", err)
	}
	defer func() { _ = f.Close() }()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(e.hdr); err != nil {
			t.Fatalf("write tar header: %v", err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write tar body: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
}

func writeZip(t *testing.T, path string, entries []struct {
	name string
	mode os.FileMode
	body []byte
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer func() { _ = f.Close() }()

	zw := zip.NewWriter(f)
	for _, e := range entries {
		method := zip.Deflate
		if len(e.body) == 0 {
			method = zip.Store
		}
		hdr := &zip.FileHeader{Name: e.name, Method: method}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("create zip entry: %v", err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatalf("write zip entry: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
}

func TestArchiveSafetyRejections(t *testing.T) {
	t.Run("zip-slip ../escape refused", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "evil.zip")
		writeZip(t, zpath, []struct {
			name string
			mode os.FileMode
			body []byte
		}{
			{name: "../escape", mode: 0o755, body: []byte("pwn")},
		})
		_, err := Extract(zpath, filepath.Join(tmp, "out"), AssetFormatZip, "app", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("zip escaping symlink refused", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "evil-sym.zip")
		writeZip(t, zpath, []struct {
			name string
			mode os.FileMode
			body []byte
		}{
			{name: "link", mode: os.ModeSymlink | 0o777, body: []byte("../../etc/passwd")},
		})
		_, err := Extract(zpath, filepath.Join(tmp, "out"), AssetFormatZip, "app", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("tar absolute path /tmp/evil refused", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "abs.tar.gz")
		body := []byte("evil")
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr:  &tar.Header{Name: "/tmp/evil", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg},
				body: body,
			},
		})
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "evil", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("tar escaping symlink refused", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "sym.tar.gz")
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr: &tar.Header{Name: "bin/escape", Typeflag: tar.TypeSymlink, Linkname: "../../outside"},
			},
		})
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "app", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("tar MaxExtractBytes exceeded", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "big.tar.gz")
		body := bytes.Repeat([]byte("A"), 4096)
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr:  &tar.Header{Name: "app", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg},
				body: body,
			},
		})
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "app", 1024)
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("got err=%v, want ErrExtractTooLarge", err)
		}
	})

	t.Run("zip MaxExtractBytes exceeded", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "big.zip")
		writeZip(t, zpath, []struct {
			name string
			mode os.FileMode
			body []byte
		}{
			{name: "app", mode: 0o755, body: bytes.Repeat([]byte("Z"), 4096)},
		})
		_, err := Extract(zpath, filepath.Join(tmp, "out"), AssetFormatZip, "app", 1024)
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("got err=%v, want ErrExtractTooLarge", err)
		}
	})

	t.Run("zip entry count cap exceeded", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "many.zip")
		entries := make([]struct {
			name string
			mode os.FileMode
			body []byte
		}, maxArchiveEntries+1)
		for i := range entries {
			entries[i] = struct {
				name string
				mode os.FileMode
				body []byte
			}{name: fmt.Sprintf("f%05d", i), mode: 0o644}
		}
		writeZip(t, zpath, entries)
		outDir := filepath.Join(tmp, "out")
		_, err := Extract(zpath, outDir, AssetFormatZip, "app", 1<<20)
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("got err=%v, want ErrExtractTooLarge", err)
		}
		created, _ := os.ReadDir(outDir)
		if len(created) != 0 {
			t.Fatalf("expected 0 extracted files when entry cap exceeded, got %d", len(created))
		}
	})

	t.Run("zip NTFS ADS colon segment foo/bar:ads refused", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "ads.zip")
		writeZip(t, zpath, []struct {
			name string
			mode os.FileMode
			body []byte
		}{
			{name: "foo/bar:ads", mode: 0o755, body: []byte("ads")},
		})
		_, err := Extract(zpath, filepath.Join(tmp, "out"), AssetFormatZip, "bar", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("tar NTFS ADS colon segment foo/bar:ads refused", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "ads.tar.gz")
		body := []byte("ads")
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr:  &tar.Header{Name: "foo/bar:ads", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg},
				body: body,
			},
		})
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "bar", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})

	t.Run("tar decompressed stream exceeds MaxExtractBytes via headers", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "headers.tar.gz")
		entries := make([]struct {
			hdr  *tar.Header
			body []byte
		}, 64)
		for i := range entries {
			entries[i] = struct {
				hdr  *tar.Header
				body []byte
			}{
				hdr: &tar.Header{Name: fmt.Sprintf("d%02d/", i), Typeflag: tar.TypeDir, Mode: 0o755},
			}
		}
		writeTarGz(t, tpath, entries)
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "app", 4096)
		if !errors.Is(err, ErrExtractTooLarge) {
			t.Fatalf("got err=%v, want ErrExtractTooLarge", err)
		}
	})

	t.Run("tar symlink targeting colon ADS path refused", func(t *testing.T) {
		tmp := t.TempDir()
		tpath := filepath.Join(tmp, "ads-sym.tar.gz")
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr: &tar.Header{Name: "bin/link", Typeflag: tar.TypeSymlink, Linkname: "foo/bar:ads"},
			},
		})
		_, err := Extract(tpath, filepath.Join(tmp, "out"), AssetFormatTarGz, "app", 1<<20)
		if !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("got err=%v, want ErrUnsafeArchivePath", err)
		}
	})
}

func TestExtractRawRejectsMislabeledArchives(t *testing.T) {
	t.Run("gzip bytes named as raw asset refused", func(t *testing.T) {
		tmp := t.TempDir()
		asset := filepath.Join(tmp, "demo-linux")
		tpath := filepath.Join(tmp, "demo.tar.gz")
		writeTarGz(t, tpath, []struct {
			hdr  *tar.Header
			body []byte
		}{
			{
				hdr:  &tar.Header{Name: "demo", Mode: 0o755, Size: 4, Typeflag: tar.TypeReg},
				body: []byte("bin\n"),
			},
		})
		gzBytes, err := os.ReadFile(tpath)
		if err != nil {
			t.Fatalf("read tar.gz: %v", err)
		}
		if err := os.WriteFile(asset, gzBytes, 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		outDir := filepath.Join(tmp, "out")
		_, err = Extract(asset, outDir, AssetFormatRaw, "demo", 1<<20)
		if err == nil {
			t.Fatal("expected error for gzip bytes passed as raw asset")
		}
		entries, _ := os.ReadDir(outDir)
		if len(entries) != 0 {
			t.Fatalf("expected no files installed, got %d", len(entries))
		}
	})

	t.Run("zip bytes named as raw asset refused", func(t *testing.T) {
		tmp := t.TempDir()
		zpath := filepath.Join(tmp, "demo.zip")
		writeZip(t, zpath, []struct {
			name string
			mode os.FileMode
			body []byte
		}{
			{name: "demo", mode: 0o755, body: []byte("bin")},
		})
		zipBytes, err := os.ReadFile(zpath)
		if err != nil {
			t.Fatalf("read zip: %v", err)
		}
		asset := filepath.Join(tmp, "demo-linux")
		if err := os.WriteFile(asset, zipBytes, 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		_, err = Extract(asset, filepath.Join(tmp, "out"), AssetFormatRaw, "demo", 1<<20)
		if err == nil {
			t.Fatal("expected error for zip bytes passed as raw asset")
		}
	})

	t.Run("plain raw executable still extracted", func(t *testing.T) {
		tmp := t.TempDir()
		asset := filepath.Join(tmp, "demo-linux")
		want := []byte("\x7fELFfake-binary")
		if err := os.WriteFile(asset, want, 0o644); err != nil {
			t.Fatalf("write asset: %v", err)
		}
		got, err := Extract(asset, filepath.Join(tmp, "out"), AssetFormatRaw, "demo", 1<<20)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		data, err := os.ReadFile(got)
		if err != nil {
			t.Fatalf("read extracted: %v", err)
		}
		if !bytes.Equal(data, want) {
			t.Fatalf("extracted bytes = %q, want %q", data, want)
		}
	})
}
