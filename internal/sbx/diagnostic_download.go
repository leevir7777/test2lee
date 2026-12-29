package sbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var diagnosticName = regexp.MustCompile(`^lee-diagnostics-[0-9]{14}-[a-f0-9]{16}\.zip$`)

const diagnosticArchiveLimit = 64 << 20
const diagnosticStoragePrefix = "LeeDiag1\x00"

type diagnosticSidecar struct {
	DiagnosticsManifest
	ZipSHA256 string `json:"zip_sha256"`
	ZipBytes  int64  `json:"zip_bytes"`
}

type diagnosticPayload struct {
	*bytes.Reader
	raw []byte
}

func (d *diagnosticPayload) Close() error {
	clear(d.raw)
	d.raw = nil
	d.Reader.Reset(nil)
	return nil
}

// Nothing readable is staged in the application directory on Windows.
func saveDiagnosticFile(target string, payload []byte) error {
	data, err := protectDiagnosticFile(filepath.Base(target), payload)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".diagnostics-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if n, err := tmp.Write(data); err != nil || n != len(data) {
		return io.ErrShortWrite
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

// Accept a previous plain ZIP only as a matched plain ZIP + manifest pair.
// A failed DPAPI check is terminal. Never fall back to treating it as ZIP.
func readDiagnosticFile(path string, limit int) ([]byte, bool, error) {
	f, err := openDiagnosticArchive(path)
	if err != nil {
		return nil, false, ErrNotFound
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(limit+4097)))
	if e != nil || len(b) > limit+4096 {
		return nil, false, ErrNotFound
	}
	data, protected := bytes.CutPrefix(b, []byte(diagnosticStoragePrefix))
	if protected {
		data, e = unprotectDiagnosticFile(filepath.Base(path), data)
	}
	if e != nil || len(data) > limit {
		return nil, false, ErrNotFound
	}
	return data, protected, nil
}

func verifiedDiagnosticDownload(path string) (*diagnosticPayload, error) {
	if !diagnosticName.MatchString(filepath.Base(path)) {
		return nil, ErrNotFound
	}
	meta, encrypted, err := readDiagnosticFile(path+".manifest.json", 16384)
	if err != nil {
		return nil, ErrNotFound
	}
	defer clear(meta)
	var side diagnosticSidecar
	if json.Unmarshal(meta, &side) != nil || side.FileCount != 5 || len(side.Files) != 5 || side.ZipBytes <= 0 || side.ZipBytes > diagnosticArchiveLimit {
		return nil, ErrNotFound
	}
	data, protected, err := readDiagnosticFile(path, int(side.ZipBytes))
	sum := sha256.Sum256(data)
	if err != nil || encrypted != protected || int64(len(data)) != side.ZipBytes || hex.EncodeToString(sum[:]) != side.ZipSHA256 || verifyDiagnosticZip(data, side.DiagnosticsManifest) != nil {
		clear(data)
		return nil, ErrNotFound
	}
	return &diagnosticPayload{bytes.NewReader(data), data}, nil
}
