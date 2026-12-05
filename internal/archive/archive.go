// Package archive extracts local source archives for auditing. Extraction is
// deliberately defensive: an audit target may be an untrusted plugin ZIP, so the
// extractor rejects traversal, absolute paths, links and oversized archives.
package archive

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Extraction errors that callers can branch on.
var (
	ErrUnsafePath  = errors.New("archive: entry escapes the extraction root")
	ErrUnsupported = errors.New("archive: unsupported entry type")
	ErrTooLarge    = errors.New("archive: extraction limits exceeded")
)

// Limits bounds an extraction so a malicious archive cannot exhaust the disk.
type Limits struct {
	MaxFiles      int
	MaxFileBytes  int64
	MaxTotalBytes int64
}

// DefaultLimits are sized for a large plugin or theme bundle.
func DefaultLimits() Limits {
	return Limits{
		MaxFiles:      20000,
		MaxFileBytes:  64 * 1024 * 1024,
		MaxTotalBytes: 512 * 1024 * 1024,
	}
}

// Stats reports what was extracted.
type Stats struct {
	Files int
	Bytes int64
}

// ExtractZip extracts src into dst. Directories are created as needed, files are
// written with 0600, and every entry path is verified to stay inside dst.
func ExtractZip(src, dst string, limits Limits) (Stats, error) {
	var stats Stats
	if limits.MaxFiles <= 0 {
		limits = DefaultLimits()
	}
	reader, err := zip.OpenReader(src)
	if err != nil {
		return stats, fmt.Errorf("archive: open %s: %w", filepath.Base(src), err)
	}
	defer reader.Close()
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return stats, fmt.Errorf("archive: create destination: %w", err)
	}
	root, err := filepath.Abs(dst)
	if err != nil {
		return stats, fmt.Errorf("archive: resolve destination: %w", err)
	}

	for _, entry := range reader.File {
		target, err := safeTarget(root, entry.Name)
		if err != nil {
			return stats, err
		}
		info := entry.FileInfo()
		switch {
		case info.IsDir():
			if err := os.MkdirAll(target, 0o700); err != nil {
				return stats, fmt.Errorf("archive: create directory: %w", err)
			}
			continue
		case info.Mode()&os.ModeSymlink != 0:
			return stats, fmt.Errorf("%w: symlink entry %q", ErrUnsupported, entry.Name)
		case !info.Mode().IsRegular():
			return stats, fmt.Errorf("%w: entry %q has mode %s", ErrUnsupported, entry.Name, info.Mode())
		}

		stats.Files++
		if stats.Files > limits.MaxFiles {
			return stats, fmt.Errorf("%w: more than %d files", ErrTooLarge, limits.MaxFiles)
		}
		if entry.UncompressedSize64 > uint64(limits.MaxFileBytes) {
			return stats, fmt.Errorf("%w: %q is larger than %d bytes", ErrTooLarge, entry.Name, limits.MaxFileBytes)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return stats, fmt.Errorf("archive: create parent directory: %w", err)
		}
		written, err := writeEntry(entry, target, limits.MaxFileBytes)
		if err != nil {
			return stats, err
		}
		stats.Bytes += written
		if stats.Bytes > limits.MaxTotalBytes {
			return stats, fmt.Errorf("%w: extracted more than %d bytes", ErrTooLarge, limits.MaxTotalBytes)
		}
	}
	return stats, nil
}

// safeTarget rejects absolute paths, parent traversal and separators that could
// escape the extraction root.
func safeTarget(root, name string) (string, error) {
	normalized := strings.ReplaceAll(name, "\\", "/")
	if normalized == "" {
		return "", fmt.Errorf("%w: empty entry name", ErrUnsafePath)
	}
	if strings.HasPrefix(normalized, "/") || filepath.IsAbs(normalized) {
		return "", fmt.Errorf("%w: absolute entry %q", ErrUnsafePath, name)
	}
	if path.IsAbs(normalized) || strings.HasPrefix(normalized, "../") || normalized == ".." ||
		strings.Contains(normalized, "/../") || strings.HasPrefix(normalized, "./../") {
		return "", fmt.Errorf("%w: parent traversal in %q", ErrUnsafePath, name)
	}
	cleaned := path.Clean(normalized)
	if cleaned == "." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: parent traversal in %q", ErrUnsafePath, name)
	}
	target := filepath.Join(root, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q resolves outside the root", ErrUnsafePath, name)
	}
	return target, nil
}

func writeEntry(entry *zip.File, target string, maxBytes int64) (int64, error) {
	src, err := entry.Open()
	if err != nil {
		return 0, fmt.Errorf("archive: open entry %q: %w", entry.Name, err)
	}
	defer src.Close()
	dst, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("archive: create %q: %w", entry.Name, err)
	}
	// Read one byte past the per-file limit so a lying header cannot expand past it.
	written, copyErr := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	closeErr := dst.Close()
	if copyErr != nil {
		return written, fmt.Errorf("archive: write %q: %w", entry.Name, copyErr)
	}
	if closeErr != nil {
		return written, fmt.Errorf("archive: close %q: %w", entry.Name, closeErr)
	}
	if written > maxBytes {
		return written, fmt.Errorf("%w: %q expanded past %d bytes", ErrTooLarge, entry.Name, maxBytes)
	}
	return written, nil
}
