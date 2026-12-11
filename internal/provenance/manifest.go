// Package provenance implements the Sallyport provenance manifest format,
// its verification rules, and the append-only refresh and add operations.
package provenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

const (
	// SchemaVersion is the only manifest schema version this package accepts.
	SchemaVersion = 1
	// HashAlgorithm is the only destination/source digest algorithm accepted.
	HashAlgorithm = "SHA-256"
	// ManifestFilename is the repository-relative manifest path.
	ManifestFilename = "provenance.json"
	// SelfRecordPath is the manifest record that describes the manifest itself.
	SelfRecordPath = ManifestFilename
)

// Classification describes how a destination file relates to its source.
type Classification string

const (
	// ClassNew marks a file authored for this repository.
	ClassNew Classification = "new"
	// ClassImportedVerbatim marks a file copied without content changes. Verify
	// requires source_sha256 and destination_sha256 to be equal.
	ClassImportedVerbatim Classification = "imported-verbatim"
	// ClassImportedModified marks a file imported with changed content. Verify
	// requires source_sha256 and destination_sha256 to differ.
	ClassImportedModified Classification = "imported-modified"
)

// Valid reports whether c is a supported classification.
func (c Classification) Valid() bool {
	switch c {
	case ClassNew, ClassImportedVerbatim, ClassImportedModified:
		return true
	default:
		return false
	}
}

// Imported reports whether c requires source repository fields.
func (c Classification) Imported() bool {
	return c == ClassImportedVerbatim || c == ClassImportedModified
}

// Snapshots maps a source repository name to its pinned commit.
type Snapshots map[string]string

// Lookup returns the pinned commit for repository.
func (s Snapshots) Lookup(repository string) (string, bool) {
	commit, ok := s[repository]
	return commit, ok
}

// MarshalJSON emits snapshots in the historical manifest order: the two known
// upstream repositories first, then any additional repository names sorted.
func (s Snapshots) MarshalJSON() ([]byte, error) {
	known := []string{"win-rdp-mcp", "ssh-mcp"}
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	write := func(key, value string) error {
		if !first {
			buf.WriteByte(',')
		}
		first = false
		k, err := marshalNoEscape(key)
		if err != nil {
			return err
		}
		v, err := marshalNoEscape(value)
		if err != nil {
			return err
		}
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(v)
		return nil
	}
	seen := make(map[string]bool, len(s))
	for _, key := range known {
		value, ok := s[key]
		if !ok {
			continue
		}
		if err := write(key, value); err != nil {
			return nil, err
		}
		seen[key] = true
	}
	rest := make([]string, 0, len(s))
	for key := range s {
		if !seen[key] {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	for _, key := range rest {
		if err := write(key, s[key]); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// FileRecord is one destination file entry in the manifest.
//
// Pointer fields distinguish an explicit null (or absent optional field) from
// an empty string; the manifest schema uses null for "not applicable".
type FileRecord struct {
	Path                          string
	Classification                Classification
	SourceRepository              *string
	SourceCommit                  *string
	SourcePath                    *string
	SourceSHA256                  *string
	Modifications                 []string
	Reason                        string
	DestinationSHA256             *string
	SourceURL                     *string
	SourceGitBlob                 *string
	LicenseBasis                  *string
	ReviewedBaseDestinationSHA256 *string
	HashPolicy                    *string
	Extra                         map[string]json.RawMessage
}

// Clone returns a deep copy of the record. Pointer values point at immutable
// strings; slices and maps are copied so callers can append without aliasing.
func (r FileRecord) Clone() FileRecord {
	c := r
	if r.Modifications != nil {
		c.Modifications = append([]string(nil), r.Modifications...)
	}
	if r.Extra != nil {
		c.Extra = make(map[string]json.RawMessage, len(r.Extra))
		for k, v := range r.Extra {
			c.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	return c
}

// newRecordJSON and importedRecordJSON pin the historical key order of the two
// record shapes. The manifest is append-only, so byte-level stability matters.
type newRecordJSON struct {
	Path                          string         `json:"path"`
	Classification                Classification `json:"classification"`
	SourceRepository              *string        `json:"source_repository"`
	SourceCommit                  *string        `json:"source_commit"`
	SourcePath                    *string        `json:"source_path"`
	SourceSHA256                  *string        `json:"source_sha256"`
	Modifications                 []string       `json:"modifications"`
	Reason                        string         `json:"reason"`
	DestinationSHA256             *string        `json:"destination_sha256"`
	ReviewedBaseDestinationSHA256 *string        `json:"reviewed_base_destination_sha256,omitempty"`
	HashPolicy                    *string        `json:"hash_policy,omitempty"`
}

type importedRecordJSON struct {
	Path                          string         `json:"path"`
	Classification                Classification `json:"classification"`
	SourceRepository              *string        `json:"source_repository"`
	SourceURL                     *string        `json:"source_url"`
	SourceCommit                  *string        `json:"source_commit"`
	SourcePath                    *string        `json:"source_path"`
	SourceSHA256                  *string        `json:"source_sha256"`
	DestinationSHA256             *string        `json:"destination_sha256"`
	Modifications                 []string       `json:"modifications"`
	Reason                        string         `json:"reason"`
	SourceGitBlob                 *string        `json:"source_git_blob"`
	LicenseBasis                  *string        `json:"license_basis"`
	ReviewedBaseDestinationSHA256 *string        `json:"reviewed_base_destination_sha256,omitempty"`
	HashPolicy                    *string        `json:"hash_policy,omitempty"`
}

// MarshalJSON emits the record in the canonical historical key order. Records
// that carry any source field use the imported shape; pure new records use the
// new shape that keeps the four source keys as explicit nulls.
func (r FileRecord) MarshalJSON() ([]byte, error) {
	modifications := r.Modifications
	if modifications == nil {
		modifications = []string{}
	}
	if r.SourceRepository == nil && r.SourceURL == nil && r.SourceGitBlob == nil && r.LicenseBasis == nil {
		return marshalWithExtra(newRecordJSON{
			Path:                          r.Path,
			Classification:                r.Classification,
			SourceRepository:              r.SourceRepository,
			SourceCommit:                  r.SourceCommit,
			SourcePath:                    r.SourcePath,
			SourceSHA256:                  r.SourceSHA256,
			Modifications:                 modifications,
			Reason:                        r.Reason,
			DestinationSHA256:             r.DestinationSHA256,
			ReviewedBaseDestinationSHA256: r.ReviewedBaseDestinationSHA256,
			HashPolicy:                    r.HashPolicy,
		}, r.Extra)
	}
	return marshalWithExtra(importedRecordJSON{
		Path:                          r.Path,
		Classification:                r.Classification,
		SourceRepository:              r.SourceRepository,
		SourceURL:                     r.SourceURL,
		SourceCommit:                  r.SourceCommit,
		SourcePath:                    r.SourcePath,
		SourceSHA256:                  r.SourceSHA256,
		DestinationSHA256:             r.DestinationSHA256,
		Modifications:                 modifications,
		Reason:                        r.Reason,
		SourceGitBlob:                 r.SourceGitBlob,
		LicenseBasis:                  r.LicenseBasis,
		ReviewedBaseDestinationSHA256: r.ReviewedBaseDestinationSHA256,
		HashPolicy:                    r.HashPolicy,
	}, r.Extra)
}

// UnmarshalJSON accepts every known field and retains unknown fields in Extra.
func (r *FileRecord) UnmarshalJSON(data []byte) error {
	type wire struct {
		Path                          string         `json:"path"`
		Classification                Classification `json:"classification"`
		SourceRepository              *string        `json:"source_repository"`
		SourceCommit                  *string        `json:"source_commit"`
		SourcePath                    *string        `json:"source_path"`
		SourceSHA256                  *string        `json:"source_sha256"`
		Modifications                 []string       `json:"modifications"`
		Reason                        string         `json:"reason"`
		DestinationSHA256             *string        `json:"destination_sha256"`
		SourceURL                     *string        `json:"source_url"`
		SourceGitBlob                 *string        `json:"source_git_blob"`
		LicenseBasis                  *string        `json:"license_basis"`
		ReviewedBaseDestinationSHA256 *string        `json:"reviewed_base_destination_sha256"`
		HashPolicy                    *string        `json:"hash_policy"`
	}
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*r = FileRecord{
		Path:                          w.Path,
		Classification:                w.Classification,
		SourceRepository:              w.SourceRepository,
		SourceCommit:                  w.SourceCommit,
		SourcePath:                    w.SourcePath,
		SourceSHA256:                  w.SourceSHA256,
		Modifications:                 w.Modifications,
		Reason:                        w.Reason,
		DestinationSHA256:             w.DestinationSHA256,
		SourceURL:                     w.SourceURL,
		SourceGitBlob:                 w.SourceGitBlob,
		LicenseBasis:                  w.LicenseBasis,
		ReviewedBaseDestinationSHA256: w.ReviewedBaseDestinationSHA256,
		HashPolicy:                    w.HashPolicy,
	}
	if r.Modifications == nil {
		r.Modifications = []string{}
	}
	extra, err := unknownFields(data,
		"path", "classification", "source_repository", "source_commit",
		"source_path", "source_sha256", "modifications", "reason",
		"destination_sha256", "source_url", "source_git_blob", "license_basis",
		"reviewed_base_destination_sha256", "hash_policy",
	)
	if err != nil {
		return err
	}
	r.Extra = extra
	return nil
}

// ModuleRef is a pinned module dependency.
type ModuleRef struct {
	Module  string
	Version string
	Extra   map[string]json.RawMessage
}

type moduleRefJSON struct {
	Module  string `json:"module"`
	Version string `json:"version"`
}

// MarshalJSON preserves the module/version order and appends unknown fields.
func (m ModuleRef) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(moduleRefJSON{Module: m.Module, Version: m.Version}, m.Extra)
}

// UnmarshalJSON accepts module/version and retains unknown fields.
func (m *ModuleRef) UnmarshalJSON(data []byte) error {
	type wire moduleRefJSON
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	extra, err := unknownFields(data, "module", "version")
	if err != nil {
		return err
	}
	*m = ModuleRef{Module: w.Module, Version: w.Version, Extra: extra}
	return nil
}

// CryptoUnion is the pinned union crypto module dependency.
type CryptoUnion struct {
	Module  string
	Version string
	Reason  string
	Extra   map[string]json.RawMessage
}

type cryptoUnionJSON struct {
	Module  string `json:"module"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// MarshalJSON preserves the module/version/reason order.
func (c CryptoUnion) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(cryptoUnionJSON{Module: c.Module, Version: c.Version, Reason: c.Reason}, c.Extra)
}

// UnmarshalJSON accepts module/version/reason and retains unknown fields.
func (c *CryptoUnion) UnmarshalJSON(data []byte) error {
	type wire cryptoUnionJSON
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	extra, err := unknownFields(data, "module", "version", "reason")
	if err != nil {
		return err
	}
	*c = CryptoUnion{Module: w.Module, Version: w.Version, Reason: w.Reason, Extra: extra}
	return nil
}

// Dependencies is the open dependency metadata object.
type Dependencies struct {
	Basis       *string
	OfficialMCP *ModuleRef
	CryptoUnion *CryptoUnion
	Extra       map[string]json.RawMessage
}

type dependenciesJSON struct {
	Basis       *string      `json:"basis,omitempty"`
	OfficialMCP *ModuleRef   `json:"official_mcp_sdk,omitempty"`
	CryptoUnion *CryptoUnion `json:"crypto_union,omitempty"`
}

// MarshalJSON keeps the historical basis/official_mcp_sdk/crypto_union order.
func (d Dependencies) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(dependenciesJSON{
		Basis:       d.Basis,
		OfficialMCP: d.OfficialMCP,
		CryptoUnion: d.CryptoUnion,
	}, d.Extra)
}

// UnmarshalJSON accepts the known dependency keys and retains unknown fields.
func (d *Dependencies) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*d = Dependencies{}
	if v, ok := raw["basis"]; ok {
		var basis string
		if err := json.Unmarshal(v, &basis); err != nil {
			return fmt.Errorf("dependencies.basis: %w", err)
		}
		d.Basis = &basis
	}
	if v, ok := raw["official_mcp_sdk"]; ok {
		var ref ModuleRef
		if err := json.Unmarshal(v, &ref); err != nil {
			return fmt.Errorf("dependencies.official_mcp_sdk: %w", err)
		}
		d.OfficialMCP = &ref
	}
	if v, ok := raw["crypto_union"]; ok {
		var union CryptoUnion
		if err := json.Unmarshal(v, &union); err != nil {
			return fmt.Errorf("dependencies.crypto_union: %w", err)
		}
		d.CryptoUnion = &union
	}
	delete(raw, "basis")
	delete(raw, "official_mcp_sdk")
	delete(raw, "crypto_union")
	d.Extra = raw
	return nil
}

// NotImported is the open object listing intentionally excluded material.
type NotImported struct {
	SSHSource              *string
	RDPInternalCmd         *string
	RDPReleaseAndPackaging *string
	Extra                  map[string]json.RawMessage
}

type notImportedJSON struct {
	SSHSource              *string `json:"ssh_source,omitempty"`
	RDPInternalCmd         *string `json:"rdp_internal_cmd,omitempty"`
	RDPReleaseAndPackaging *string `json:"rdp_release_and_packaging,omitempty"`
}

// MarshalJSON keeps the historical key order.
func (n NotImported) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(notImportedJSON{
		SSHSource:              n.SSHSource,
		RDPInternalCmd:         n.RDPInternalCmd,
		RDPReleaseAndPackaging: n.RDPReleaseAndPackaging,
	}, n.Extra)
}

// UnmarshalJSON accepts the known keys and retains unknown fields.
func (n *NotImported) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*n = NotImported{}
	decode := func(key string) (*string, error) {
		v, ok := raw[key]
		if !ok {
			return nil, nil
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, fmt.Errorf("not_imported.%s: %w", key, err)
		}
		return &s, nil
	}
	var err error
	if n.SSHSource, err = decode("ssh_source"); err != nil {
		return err
	}
	if n.RDPInternalCmd, err = decode("rdp_internal_cmd"); err != nil {
		return err
	}
	if n.RDPReleaseAndPackaging, err = decode("rdp_release_and_packaging"); err != nil {
		return err
	}
	delete(raw, "ssh_source")
	delete(raw, "rdp_internal_cmd")
	delete(raw, "rdp_release_and_packaging")
	n.Extra = raw
	return nil
}

// QualityPass records the reviewed quality-pass history.
type QualityPass struct {
	Name         string
	Date         string
	ReviewedBase string
	Scope        string
	FixRounds    []string
	Extra        map[string]json.RawMessage
}

type qualityPassJSON struct {
	Name         string   `json:"name"`
	Date         string   `json:"date"`
	ReviewedBase string   `json:"reviewed_base"`
	Scope        string   `json:"scope"`
	FixRounds    []string `json:"fix_rounds"`
}

// MarshalJSON keeps the historical quality-pass key order.
func (q QualityPass) MarshalJSON() ([]byte, error) {
	rounds := q.FixRounds
	if rounds == nil {
		rounds = []string{}
	}
	return marshalWithExtra(qualityPassJSON{
		Name:         q.Name,
		Date:         q.Date,
		ReviewedBase: q.ReviewedBase,
		Scope:        q.Scope,
		FixRounds:    rounds,
	}, q.Extra)
}

// UnmarshalJSON accepts the known keys and retains unknown fields.
func (q *QualityPass) UnmarshalJSON(data []byte) error {
	type wire qualityPassJSON
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	extra, err := unknownFields(data, "name", "date", "reviewed_base", "scope", "fix_rounds")
	if err != nil {
		return err
	}
	*q = QualityPass{
		Name:         w.Name,
		Date:         w.Date,
		ReviewedBase: w.ReviewedBase,
		Scope:        w.Scope,
		FixRounds:    w.FixRounds,
		Extra:        extra,
	}
	if q.FixRounds == nil {
		q.FixRounds = []string{}
	}
	return nil
}

// Manifest is the complete provenance.json document.
type Manifest struct {
	SchemaVersion int
	ImportDate    string
	Scope         string
	HashAlgorithm string
	HashScope     string
	Snapshots     Snapshots
	Dependencies  Dependencies
	Files         []FileRecord
	NotImported   NotImported
	QualityPass   QualityPass
	Extra         map[string]json.RawMessage
}

type manifestJSON struct {
	SchemaVersion int          `json:"schema_version"`
	ImportDate    string       `json:"import_date"`
	Scope         string       `json:"scope"`
	HashAlgorithm string       `json:"hash_algorithm"`
	HashScope     string       `json:"hash_scope"`
	Snapshots     Snapshots    `json:"snapshots"`
	Dependencies  Dependencies `json:"dependencies"`
	Files         []FileRecord `json:"files"`
	NotImported   NotImported  `json:"not_imported"`
	QualityPass   QualityPass  `json:"quality_pass"`
}

// MarshalJSON emits the manifest in the historical top-level key order.
func (m Manifest) MarshalJSON() ([]byte, error) {
	files := m.Files
	if files == nil {
		files = []FileRecord{}
	}
	return marshalWithExtra(manifestJSON{
		SchemaVersion: m.SchemaVersion,
		ImportDate:    m.ImportDate,
		Scope:         m.Scope,
		HashAlgorithm: m.HashAlgorithm,
		HashScope:     m.HashScope,
		Snapshots:     m.Snapshots,
		Dependencies:  m.Dependencies,
		Files:         files,
		NotImported:   m.NotImported,
		QualityPass:   m.QualityPass,
	}, m.Extra)
}

// UnmarshalJSON accepts every known top-level field and retains unknown ones.
func (m *Manifest) UnmarshalJSON(data []byte) error {
	type wire manifestJSON
	var w wire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	extra, err := unknownFields(data,
		"schema_version", "import_date", "scope", "hash_algorithm",
		"hash_scope", "snapshots", "dependencies", "files",
		"not_imported", "quality_pass",
	)
	if err != nil {
		return err
	}
	*m = Manifest{
		SchemaVersion: w.SchemaVersion,
		ImportDate:    w.ImportDate,
		Scope:         w.Scope,
		HashAlgorithm: w.HashAlgorithm,
		HashScope:     w.HashScope,
		Snapshots:     w.Snapshots,
		Dependencies:  w.Dependencies,
		Files:         w.Files,
		NotImported:   w.NotImported,
		QualityPass:   w.QualityPass,
		Extra:         extra,
	}
	if m.Files == nil {
		m.Files = []FileRecord{}
	}
	return nil
}

// Clone returns a deep copy of the manifest suitable for append-only updates.
func (m *Manifest) Clone() *Manifest {
	if m == nil {
		return nil
	}
	c := *m
	if m.Snapshots != nil {
		c.Snapshots = make(Snapshots, len(m.Snapshots))
		for k, v := range m.Snapshots {
			c.Snapshots[k] = v
		}
	}
	c.Files = make([]FileRecord, len(m.Files))
	for i := range m.Files {
		c.Files[i] = m.Files[i].Clone()
	}
	if m.Extra != nil {
		c.Extra = make(map[string]json.RawMessage, len(m.Extra))
		for k, v := range m.Extra {
			c.Extra[k] = append(json.RawMessage(nil), v...)
		}
	}
	return &c
}

// SelfRecord returns the manifest self record if it is the final record.
func (m *Manifest) SelfRecord() (*FileRecord, bool) {
	if len(m.Files) == 0 {
		return nil, false
	}
	last := &m.Files[len(m.Files)-1]
	if last.Path != SelfRecordPath {
		return nil, false
	}
	return last, true
}

// marshalNoEscape encodes v without HTML escaping and without the trailing
// newline that json.Encoder adds.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// marshalWithExtra encodes v as a JSON object and appends unknown fields in
// sorted key order. Unknown fields are never dropped silently.
func marshalWithExtra(v any, extra map[string]json.RawMessage) ([]byte, error) {
	base, err := marshalNoEscape(v)
	if err != nil {
		return nil, err
	}
	if len(extra) == 0 {
		return base, nil
	}
	if len(base) < 2 || base[0] != '{' || base[len(base)-1] != '}' {
		return nil, errors.New("internal error: cannot append fields to a non-object")
	}
	keys := make([]string, 0, len(extra))
	for key := range extra {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var buf bytes.Buffer
	buf.Write(base[:len(base)-1])
	empty := len(base) == 2
	for _, key := range keys {
		if !empty {
			buf.WriteByte(',')
		}
		empty = false
		k, err := marshalNoEscape(key)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		value, err := marshalNoEscape(extra[key])
		if err != nil {
			return nil, err
		}
		buf.Write(value)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// unknownFields decodes data as an object and returns all keys not in known.
func unknownFields(data []byte, known ...string) (map[string]json.RawMessage, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	for _, key := range known {
		delete(raw, key)
	}
	if len(raw) == 0 {
		return nil, nil
	}
	return raw, nil
}
