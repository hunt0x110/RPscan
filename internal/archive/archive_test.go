package archive

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractZipHappyPath(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "plugin.zip")
	writeZip(t, src, map[string]string{
		"plugin/plugin.php":  "<?php echo $_GET['x'];",
		"plugin/readme.txt":  "hello",
		"plugin/includes/a":  "a",
		"plugin/assets/x.js": "x",
	})
	dst := filepath.Join(dir, "out")
	stats, err := ExtractZip(src, dst, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Files != 4 {
		t.Fatalf("files = %d, want 4", stats.Files)
	}
	body, err := os.ReadFile(filepath.Join(dst, "plugin/plugin.php"))
	if err != nil || !strings.Contains(string(body), "$_GET") {
		t.Fatalf("content not extracted: %v", err)
	}
	info, err := os.Stat(filepath.Join(dst, "plugin/plugin.php"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestExtractZipRejectsTraversalAndAbsolutePaths(t *testing.T) {
	cases := []string{
		"../evil.php",
		"plugin/../../evil.php",
		"/tmp/evil.php",
		"..\\evil.php",
	}
	for _, name := range cases {
		dir := t.TempDir()
		src := filepath.Join(dir, "evil.zip")
		writeZip(t, src, map[string]string{name: "payload"})
		if _, err := ExtractZip(src, filepath.Join(dir, "out"), DefaultLimits()); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("%q: got %v, want ErrUnsafePath", name, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "evil.php")); err == nil {
			t.Fatalf("%q escaped the extraction root", name)
		}
	}
}

func TestExtractZipRejectsSymlinkEntries(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "links.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	header := &zip.FileHeader{Name: "plugin/link"}
	header.SetMode(os.ModeSymlink | 0o777)
	w, err := zw.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("/etc/passwd")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := ExtractZip(src, filepath.Join(dir, "out"), DefaultLimits()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
}

func TestExtractZipEnforcesLimits(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "big.zip")
	writeZip(t, src, map[string]string{
		"a.txt": strings.Repeat("a", 2048),
		"b.txt": strings.Repeat("b", 2048),
	})
	limits := Limits{MaxFiles: 10, MaxFileBytes: 4096, MaxTotalBytes: 3000}
	if _, err := ExtractZip(src, filepath.Join(dir, "out"), limits); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	limits = Limits{MaxFiles: 1, MaxFileBytes: 4096, MaxTotalBytes: 8000}
	if _, err := ExtractZip(src, filepath.Join(dir, "out2"), limits); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("file count: got %v, want ErrTooLarge", err)
	}
}
