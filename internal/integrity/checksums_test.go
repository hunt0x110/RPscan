package integrity_test

import (
	"crypto/md5"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/hunt0x110/rpscan/internal/integrity"
)

func TestVerifyRejectsSymlinkedParentOutsideRoot(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	content := []byte("<?php // outside\n")
	if err := os.WriteFile(filepath.Join(outside, "outside.php"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "wp-includes")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	checksums := map[string]string{"wp-includes/outside.php": fmt.Sprintf("%x", md5.Sum(content))}
	result := integrity.Verify(root, checksums)
	if result.Checked != 0 || len(result.Modified) != 0 || result.Skipped == 0 {
		t.Fatalf("symlink escape was checked: %+v", result)
	}
}

func TestVerifyDetectsModifiedMissingAndTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "wp-includes"), 0o700); err != nil {
		t.Fatal(err)
	}
	good := []byte("<?php // good\n")
	if err := os.WriteFile(filepath.Join(root, "wp-includes", "good.php"), good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-includes", "changed.php"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	checksums := map[string]string{
		"wp-includes/good.php":    fmt.Sprintf("%x", md5.Sum(good)),
		"wp-includes/changed.php": fmt.Sprintf("%x", md5.Sum([]byte("original"))),
		"wp-includes/missing.php": fmt.Sprintf("%x", md5.Sum([]byte("missing"))),
		"../outside.php":          fmt.Sprintf("%x", md5.Sum([]byte("outside"))),
		"wp-content/plugin.php":   fmt.Sprintf("%x", md5.Sum([]byte("site data"))),
	}
	result := integrity.Verify(root, checksums)
	if result.Checked != 2 {
		t.Fatalf("checked = %d, want 2", result.Checked)
	}
	if len(result.Modified) != 1 || result.Modified[0] != "wp-includes/changed.php" {
		t.Fatalf("modified = %+v", result.Modified)
	}
	if len(result.Missing) != 1 || result.Missing[0] != "wp-includes/missing.php" {
		t.Fatalf("missing = %+v", result.Missing)
	}
	if result.Skipped < 2 {
		t.Fatalf("traversal/site-data paths were not skipped: %+v", result)
	}
}
