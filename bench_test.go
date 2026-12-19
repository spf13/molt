package molt

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func deterministicPayload(size int) []byte {
	buf := make([]byte, size)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := range buf {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		buf[i] = byte(x)
	}
	return buf
}

func deterministicArchiveEntries() []struct {
	name string
	mode int64
	body []byte
} {
	entries := make([]struct {
		name string
		mode int64
		body []byte
	}, 0, 44)
	entries = append(entries,
		struct {
			name string
			mode int64
			body []byte
		}{name: "tool_1.4.2_linux_amd64/tool", mode: 0o755, body: deterministicPayload(256 << 10)},
		struct {
			name string
			mode int64
			body []byte
		}{name: "tool_1.4.2_linux_amd64/README.md", mode: 0o644, body: bytes.Repeat([]byte("documentation line for tool release\n"), 64)},
		struct {
			name string
			mode int64
			body []byte
		}{name: "tool_1.4.2_linux_amd64/LICENSE", mode: 0o644, body: bytes.Repeat([]byte("Apache License Version 2.0\n"), 32)},
	)
	subdirs := []string{
		"completions/bash",
		"completions/zsh",
		"completions/fish",
		"share/man/man1",
		"share/doc/examples",
	}
	for i := range 40 {
		dir := subdirs[i%len(subdirs)]
		entries = append(entries, struct {
			name string
			mode int64
			body []byte
		}{
			name: fmt.Sprintf("tool_1.4.2_linux_amd64/%s/item-%02d.txt", dir, i),
			mode: 0o644,
			body: bytes.Repeat([]byte("config and manual content entry\n"), 16),
		})
	}
	return entries
}

func buildBenchTarGz(b *testing.B, path string) {
	b.Helper()
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range deterministicArchiveEntries() {
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Size:     int64(len(e.body)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			b.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			b.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		b.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		b.Fatal(err)
	}
}

func buildBenchZip(b *testing.B, path string) {
	b.Helper()
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	zw := zip.NewWriter(f)
	for _, e := range deterministicArchiveEntries() {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		hdr.SetMode(os.FileMode(e.mode))
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			b.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkParseVersion(b *testing.B) {
	inputs := []string{
		"1.2.3",
		"v2.14.0",
		"v3.0.1-rc.12",
		"1.0.0-alpha.beta.1",
		"v1.9.8-beta.2+20260601.abcdef",
		"12.34.56+build.42",
		"0.1.0-0.3.7",
		"v10.20.30",
	}
	b.ReportAllocs()
	var sink Version
	for b.Loop() {
		for _, in := range inputs {
			v, err := ParseVersion(in)
			if err != nil {
				b.Fatal(err)
			}
			sink = v
		}
	}
	_ = sink
}

func BenchmarkCompareVersion(b *testing.B) {
	pairs := [][2]Version{
		{MustParseVersion("1.2.3"), MustParseVersion("1.2.4")},
		{MustParseVersion("1.2.3-alpha.1"), MustParseVersion("1.2.3-alpha.10")},
		{MustParseVersion("1.2.3-alpha.beta"), MustParseVersion("1.2.3-alpha.1")},
		{MustParseVersion("1.2.3-rc.1+build.1"), MustParseVersion("1.2.3-rc.1+build.2")},
		{MustParseVersion("1.2.3"), MustParseVersion("1.2.3-rc.1")},
		{MustParseVersion("2.0.0-beta.2.1"), MustParseVersion("2.0.0-beta.2.10")},
	}
	b.ReportAllocs()
	var sink int
	for b.Loop() {
		for _, p := range pairs {
			sink += p[0].Compare(p[1])
		}
	}
	_ = sink
}

func BenchmarkVersionString(b *testing.B) {
	versions := []Version{
		MustParseVersion("v1.2.3"),
		MustParseVersion("v2.14.0-rc.12"),
		MustParseVersion("v1.9.8-beta.2+20260601.abcdef"),
		MustParseVersion("12.34.56+build.42"),
	}
	b.ReportAllocs()
	var sink int
	for b.Loop() {
		for _, v := range versions {
			sink += len(v.String())
		}
	}
	_ = sink
}

func BenchmarkExtractTarGz(b *testing.B) {
	base := b.TempDir()
	archivePath := filepath.Join(base, "release.tar.gz")
	buildBenchTarGz(b, archivePath)
	destDir := filepath.Join(base, "out")
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		got, err := Extract(archivePath, destDir, AssetFormatTarGz, "tool", 16<<20)
		if err != nil {
			b.Fatal(err)
		}
		if filepath.Base(got) != "tool" {
			b.Fatalf("unexpected binary path %q", got)
		}
	}
}

func BenchmarkExtractZip(b *testing.B) {
	base := b.TempDir()
	archivePath := filepath.Join(base, "release.zip")
	buildBenchZip(b, archivePath)
	destDir := filepath.Join(base, "out")
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		got, err := Extract(archivePath, destDir, AssetFormatZip, "tool", 16<<20)
		if err != nil {
			b.Fatal(err)
		}
		if filepath.Base(got) != "tool" {
			b.Fatalf("unexpected binary path %q", got)
		}
	}
}
