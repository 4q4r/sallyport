package provenance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"
)

// Load reads and parses a manifest file. It rejects non-UTF-8 input so a
// decode cannot silently replace invalid bytes with U+FFFD and later rewrite
// a different file.
func Load(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("read manifest %s: file is empty", path)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("read manifest %s: file is not valid UTF-8", path)
	}
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return &manifest, nil
}

// LoadRoot loads root/provenance.json.
func LoadRoot(root string) (*Manifest, error) {
	return Load(filepath.Join(root, ManifestFilename))
}

// MarshalCanonical renders the manifest in the canonical format: two-space
// indentation, UTF-8, no HTML escaping and exactly one trailing newline.
func MarshalCanonical(m *Manifest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("encode manifest: %w", err)
	}
	return buf.Bytes(), nil
}

// Save writes the manifest atomically through a temporary file in the same
// directory, so an interrupted refresh cannot truncate the historical record.
func Save(path string, m *Manifest) error {
	data, err := MarshalCanonical(m)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary manifest in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set permissions on %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace manifest %s: %w", path, err)
	}
	return nil
}

// SaveRoot writes root/provenance.json.
func SaveRoot(root string, m *Manifest) error {
	return Save(filepath.Join(root, ManifestFilename), m)
}
